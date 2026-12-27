/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.binding.generacmobilelink.internal.handler;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HexFormat;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.binding.generacmobilelink.internal.api.Auth0Client;
import org.openhab.binding.generacmobilelink.internal.api.AuthException;
import org.openhab.binding.generacmobilelink.internal.api.AuthException.Reason;
import org.openhab.binding.generacmobilelink.internal.api.DPoPKey;
import org.openhab.binding.generacmobilelink.internal.api.MfaRequiredException;
import org.openhab.binding.generacmobilelink.internal.api.OAuthErrorException;
import org.openhab.binding.generacmobilelink.internal.api.PendingLogin;
import org.openhab.binding.generacmobilelink.internal.api.ThrottledException;
import org.openhab.binding.generacmobilelink.internal.api.TokenSet;
import org.openhab.binding.generacmobilelink.internal.config.GeneracMobileLinkAccountConfiguration;
import org.openhab.core.storage.Storage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keeps an account logged in: hands out the current access token, refreshes it before it expires, logs in again
 * when the refresh token stops working, and holds a login that waits for a one-time code.
 *
 * Logins are rationed, because each one costs several requests to Auth0 and, on accounts with SMS or email codes,
 * sends the user a message. After a failed login the next one waits, starting at {@link #MIN_LOGIN_BACKOFF} and
 * doubling up to {@link #MAX_LOGIN_BACKOFF}. A login that waited for a code in vain is only started again after
 * the configuration was applied again, see {@link #configurationApplied()}. Token refreshes that Auth0 refuses or
 * throttles, and refreshed tokens that the API then rejects, are spaced out the same way, from
 * {@link #MIN_REFRESH_BACKOFF} up to {@link #MAX_LOGIN_BACKOFF}, so that an error that does not heal (a retired
 * client, a wrong clock) does not hit Auth0 on every poll; plain network errors are not, so the bridge recovers as
 * soon as the network does. A {@code Retry-After} from Auth0 is honoured for both when it asks for longer. Saving
 * the configuration clears both waits.
 *
 * The refresh token and its DPoP key are persisted so that a restart does not need a new login, which would ask for
 * a new one-time code on accounts with MFA. They belong to the account they were issued for and are dropped when the
 * configured username changes.
 *
 * A refresh token only lives for a fixed time from its login (90 days at Generac), however often it is refreshed. To
 * renew it at a time of the user's choosing, entering a new one-time code while the current login still works starts
 * a second login next to it, see {@link #renewIfRequested}. The current tokens stay in use until the second login has
 * succeeded and replace nothing if it fails.
 *
 * @author Chris Harris - Initial contribution
 */
@NonNullByDefault
class AuthSession {
    static final String KEY_USERNAME = "username";
    static final String KEY_REFRESH_TOKEN = "refreshToken";
    static final String KEY_DPOP_KEY = "dpopKey";
    static final String KEY_USED_MFA_CODE = "usedMfaCode";
    /** When the stored refresh token was issued by a login (not a refresh), as an ISO-8601 instant. */
    static final String KEY_LOGIN_ISSUED_AT = "loginIssuedAt";
    /** The type of second factor whose codes the user can have before Auth0 asks for one. */
    static final String MFA_TYPE_OTP = "otp";
    /** How long a login waiting for a one-time code is kept. Auth0's login transaction does not live much longer. */
    static final Duration PENDING_LOGIN_LIFETIME = Duration.ofMinutes(10);
    static final Duration MIN_LOGIN_BACKOFF = Duration.ofMinutes(5);
    static final Duration MAX_LOGIN_BACKOFF = Duration.ofHours(1);
    static final Duration MIN_REFRESH_BACKOFF = Duration.ofMinutes(1);
    /** Access tokens are refreshed this long before they expire. */
    static final Duration EXPIRY_MARGIN = Duration.ofMinutes(5);

    private final Logger logger = LoggerFactory.getLogger(AuthSession.class);
    private final Storage<String> storage;
    private final Clock clock;

    // volatile so that getCachedAccessToken() can read it without waiting for a login in progress
    private volatile @Nullable TokenSet tokens;
    private String tokensUsername = "";
    private volatile @Nullable PendingLogin pendingLogin;
    private String pendingCredentials = "";
    private Duration loginBackoff = Duration.ZERO;
    private Instant nextLoginAllowed = Instant.MIN;
    private Duration refreshBackoff = Duration.ZERO;
    private Instant nextRefreshAllowed = Instant.MIN;
    private @Nullable IOException lastRefreshFailure;
    /** Set by {@link #configurationApplied()}, so the next refresh need not wait. */
    private volatile boolean refreshWaitCleared;
    /** Whether the token was refreshed since the API last accepted one. */
    private boolean refreshedSinceAccepted;
    /** Whether Auth0 refused the last code for the pending login, so the status keeps saying so until a new one. */
    private boolean pendingCodeRejected;
    private volatile boolean configurationApplied = true;
    /** Set when the bridge is removed, so that a login still in progress does not persist tokens again. */
    private volatile boolean closed;
    /** Why the last renewal of a working login did not (yet) succeed, see {@link #getRenewalProblem()}. */
    private volatile @Nullable Exception renewalProblem;

    AuthSession(Storage<String> storage) {
        this(storage, Clock.systemUTC());
    }

    AuthSession(Storage<String> storage, Clock clock) {
        this.storage = storage;
        this.clock = clock;
    }

    /**
     * Returns a valid access token, refreshing or logging in as needed.
     *
     * @throws MfaCodeNeededException if a login waits for a one-time code that is not configured yet
     * @throws AuthException if the login was refused
     * @throws IOException on communication errors
     */
    synchronized String getAccessToken(Auth0Client client, GeneracMobileLinkAccountConfiguration config)
            throws IOException, AuthException, MfaCodeNeededException {
        return renewIfRequested(client, config, validAccessToken(client, config));
    }

    private String validAccessToken(Auth0Client client, GeneracMobileLinkAccountConfiguration config)
            throws IOException, AuthException, MfaCodeNeededException {
        TokenSet current = tokens;
        if (refreshWaitCleared || !tokensUsername.equals(config.username)) {
            refreshWaitCleared = false;
            clearRefreshWait();
        }
        if (current == null || !tokensUsername.equals(config.username)) {
            current = loadStoredTokens(config.username);
            tokens = current;
            tokensUsername = config.username;
        }
        if (current != null && clock.instant().isBefore(current.expiresAt().minus(EXPIRY_MARGIN))) {
            return current.accessToken();
        }
        if (current != null) {
            if (clock.instant().isBefore(nextRefreshAllowed)) {
                String message = "Token refresh deferred after repeated failures, next attempt after "
                        + nextRefreshAllowed;
                // Keep reporting what Auth0 answered, which the bridge status shows
                throw lastRefreshFailure instanceof OAuthErrorException oauthError
                        ? new OAuthErrorException(oauthError.getError(), message)
                        : new IOException(message);
            }
            try {
                TokenSet refreshed = client.refresh(current.refreshToken(), current.key());
                // The wait is not cleared yet: the API may still reject the new token, see invalidateAccessToken()
                nextRefreshAllowed = Instant.MIN;
                refreshedSinceAccepted = true;
                saveTokens(config.username, refreshed);
                return refreshed.accessToken();
            } catch (AuthException e) {
                if (e.getReason() != Reason.INVALID_GRANT) {
                    throw e;
                }
                Instant issuedAt = getLoginIssuedAt();
                if (issuedAt != null) {
                    // Shows whether the configured login lifetime matches what MobileLink does
                    logger.info(
                            "The refresh token stopped working {} after its login on {} (configured lifetime: {}"
                                    + " days)",
                            Duration.between(issuedAt, clock.instant()), issuedAt, config.refreshTokenLifetimeDays);
                }
                logger.debug("Refresh token no longer valid, logging in again: {}", e.getMessage());
                clearRefreshWait();
                clearTokens();
            } catch (OAuthErrorException | ThrottledException e) {
                // Auth0 refused or throttled the refresh; plain network errors are retried on the next poll
                delayNextRefresh(e);
                throw e;
            }
        }
        TokenSet loggedIn = login(client, config);
        saveLogin(config.username, loggedIn);
        return loggedIn.accessToken();
    }

    /**
     * Logs in again while the current login still works, if the user entered a one-time code that was not used yet.
     * The new tokens replace the current ones only once that login succeeded. Each code starts one attempt at most:
     * a code that failed is not tried again, and nothing is retried by itself, so that a renewal never sends SMS or
     * email messages the user did not ask for.
     *
     * With an authenticator app the entered code completes the login at once. With SMS or email the entered code
     * only asks for the renewal, since the code that counts is only sent once the login has started; the login then
     * waits for it, up to {@link #PENDING_LOGIN_LIFETIME}, while the current tokens keep being used.
     *
     * @return the access token to use: the new one after a successful renewal, else the current one
     */
    private String renewIfRequested(Auth0Client client, GeneracMobileLinkAccountConfiguration config,
            String accessToken) {
        TokenSet current = tokens;
        if (current == null || closed) {
            return accessToken;
        }
        String credentials = config.username + "\n" + config.password;
        PendingLogin pending = pendingLogin;
        if (pending != null && !pendingCredentials.equals(credentials)) {
            logger.debug("Credentials changed, discarding the renewal that waited for a one-time code");
            pending = null;
            pendingLogin = null;
            renewalProblem = null;
        } else if (pending != null && clock.instant().isAfter(pending.getCreatedAt().plus(PENDING_LOGIN_LIFETIME))) {
            logger.debug("The renewal that waited for a one-time code has expired");
            renewalProblem = new MfaCodeNeededException(pending.getMfaType(), MfaCodeNeededException.State.EXPIRED);
            pending = null;
            pendingLogin = null;
        }
        String code = unusedMfaCode(config.mfaCode);
        if (code == null) {
            return accessToken;
        }
        try {
            TokenSet renewed;
            if (pending == null) {
                logger.info("A new MFA Code was entered, logging in to MobileLink again to renew the login");
                // This code starts one attempt only, whatever becomes of it
                markMfaCodeUsed(code);
                try {
                    renewed = client.login(config.username, config.password);
                } catch (MfaRequiredException e) {
                    pending = e.getPendingLogin();
                    pendingLogin = pending;
                    pendingCredentials = credentials;
                    pendingCodeRejected = false;
                    if (!MFA_TYPE_OTP.equals(pending.getMfaType())) {
                        // Entered before Auth0 sent the code that counts
                        throw new MfaCodeNeededException(pending.getMfaType(), MfaCodeNeededException.State.WAITING);
                    }
                    renewed = submitMfaCode(client, pending, code);
                }
            } else {
                renewed = submitMfaCode(client, pending, code);
            }
            if (closed) {
                return accessToken;
            }
            saveLogin(config.username, renewed);
            logger.info("Renewed the MobileLink login; {}", checkPreviousLogin(client, current));
            return renewed.accessToken();
        } catch (MfaCodeNeededException e) {
            logger.debug("Renewing the login: {}", e.getMessage());
            renewalProblem = e;
        } catch (AuthException | IOException e) {
            if (Thread.currentThread().isInterrupted()) {
                // dispose() cancelled the poll; that says nothing about MobileLink
                return accessToken;
            }
            logger.info("Could not renew the MobileLink login, the current one stays in use: {}", e.getMessage());
            renewalProblem = e;
        }
        return accessToken;
    }

    /**
     * Whether Auth0 still takes the refresh token of the replaced login, which tells whether a login revokes the
     * earlier ones. Its answer is discarded either way.
     */
    private String checkPreviousLogin(Auth0Client client, TokenSet previous) {
        try {
            client.refresh(previous.refreshToken(), previous.key());
            return "the previous refresh token was still accepted after the new login";
        } catch (AuthException e) {
            return e.getReason() == Reason.INVALID_GRANT ? "the new login revoked the previous refresh token"
                    : "could not check the previous refresh token: " + e.getMessage();
        } catch (IOException e) {
            return "could not check the previous refresh token: " + e.getMessage();
        }
    }

    /**
     * @return why the last renewal of a working login, see {@link #renewIfRequested}, did not succeed or is still
     *         waiting: a {@link MfaCodeNeededException}, an {@link AuthException} or an {@link IOException}; or
     *         {@code null} if there is nothing to report
     */
    @Nullable
    Exception getRenewalProblem() {
        return renewalProblem;
    }

    /**
     * @return when the stored refresh token was issued by a login, or {@code null} if it is not known, for example
     *         because the login was made by a version of the binding that did not record it
     */
    @Nullable
    Instant getLoginIssuedAt() {
        String issuedAt = storage.get(KEY_LOGIN_ISSUED_AT);
        if (issuedAt == null || storage.get(KEY_REFRESH_TOKEN) == null) {
            return null;
        }
        try {
            return Instant.parse(issuedAt);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /**
     * @return the current access token if it is still valid, without any network call or waiting for a login
     */
    @Nullable
    String getCachedAccessToken() {
        TokenSet current = tokens;
        return current != null && clock.instant().isBefore(current.expiresAt()) ? current.accessToken() : null;
    }

    /**
     * Forgets the access token after the API rejected it, so the next call refreshes it.
     */
    synchronized void invalidateAccessToken() {
        TokenSet current = tokens;
        if (current != null) {
            tokens = new TokenSet("", Instant.EPOCH, current.refreshToken(), current.key());
            // A rejected token is refreshed on the next poll; but if tokens keep being refreshed only to be
            // rejected, refresh less and less often
            if (refreshedSinceAccepted) {
                delayNextRefresh(null);
            }
        }
    }

    /**
     * Tells the session that the API accepted the access token, which ends any wait between refreshes.
     */
    synchronized void accessTokenAccepted() {
        refreshBackoff = Duration.ZERO;
        refreshedSinceAccepted = false;
    }

    private void delayNextRefresh(@Nullable IOException e) {
        refreshBackoff = nextBackoff(refreshBackoff, MIN_REFRESH_BACKOFF);
        nextRefreshAllowed = clock.instant().plus(e != null ? longest(refreshBackoff, e) : refreshBackoff);
        lastRefreshFailure = e;
    }

    private void clearRefreshWait() {
        refreshBackoff = Duration.ZERO;
        nextRefreshAllowed = Instant.MIN;
        lastRefreshFailure = null;
    }

    /**
     * Tells the session that the user saved the configuration (or openHAB started): the next login may start at
     * once, even after a login that waited for a code in vain.
     */
    void configurationApplied() {
        configurationApplied = true;
        refreshWaitCleared = true;
    }

    /**
     * Forgets everything, including the persisted tokens, for good. Does not wait for a login in progress: thing
     * removal calls this before dispose(), so a poll may still be running; it no longer persists anything.
     */
    void reset() {
        closed = true;
        clearTokens();
        pendingLogin = null;
        renewalProblem = null;
        storage.remove(KEY_USED_MFA_CODE);
    }

    private TokenSet login(Auth0Client client, GeneracMobileLinkAccountConfiguration config)
            throws IOException, AuthException, MfaCodeNeededException {
        String credentials = config.username + "\n" + config.password;
        String code = unusedMfaCode(config.mfaCode);
        PendingLogin pending = pendingLogin;
        if (pending != null && !pendingCredentials.equals(credentials)) {
            logger.debug("Credentials changed, discarding the login that waited for a one-time code");
            pending = null;
            pendingLogin = null;
        } else if (pending != null && clock.instant().isAfter(pending.getCreatedAt().plus(PENDING_LOGIN_LIFETIME))) {
            if (!configurationApplied) {
                // Starting over by itself would send a new SMS or email every ten minutes until someone reacts
                throw new MfaCodeNeededException(pending.getMfaType(), MfaCodeNeededException.State.EXPIRED);
            }
            logger.debug("The login that waited for a one-time code has expired, starting over");
            pending = null;
            pendingLogin = null;
        }
        if (pending == null) {
            if (!configurationApplied && clock.instant().isBefore(nextLoginAllowed)) {
                throw new IOException("Last login failed, next attempt after " + nextLoginAllowed);
            }
            if (configurationApplied) {
                // The user saved the configuration: forget earlier failures entirely, not just for this attempt
                loginBackoff = Duration.ZERO;
            }
            configurationApplied = false;
            try {
                logger.debug("Logging in to MobileLink");
                TokenSet result = client.login(config.username, config.password);
                if (code != null) {
                    // The account asks for no code; a code left in the configuration must not start a renewal
                    markMfaCodeUsed(code);
                }
                loginSucceeded();
                return result;
            } catch (MfaRequiredException e) {
                pending = e.getPendingLogin();
                pendingLogin = pending;
                pendingCredentials = credentials;
                pendingCodeRejected = false;
            } catch (IOException e) {
                loginFailed(e);
                throw e;
            }
        }
        if (code == null) {
            throw new MfaCodeNeededException(pending.getMfaType(),
                    pendingCodeRejected ? MfaCodeNeededException.State.REJECTED : MfaCodeNeededException.State.WAITING);
        }
        return submitMfaCode(client, pending, code);
    }

    private void loginSucceeded() {
        loginBackoff = Duration.ZERO;
        nextLoginAllowed = Instant.MIN;
    }

    private void loginFailed(IOException e) {
        if (Thread.currentThread().isInterrupted()) {
            // dispose() cancelled the login; that says nothing about MobileLink
            return;
        }
        loginBackoff = nextBackoff(loginBackoff, MIN_LOGIN_BACKOFF);
        nextLoginAllowed = clock.instant().plus(longest(loginBackoff, e));
    }

    private static Duration nextBackoff(Duration current, Duration min) {
        Duration doubled = current.multipliedBy(2);
        return current.isZero() ? min : doubled.compareTo(MAX_LOGIN_BACKOFF) > 0 ? MAX_LOGIN_BACKOFF : doubled;
    }

    /** The backoff, or Auth0's Retry-After if that is longer. */
    private static Duration longest(Duration backoff, IOException e) {
        Duration retryAfter = e instanceof ThrottledException throttled ? throttled.getRetryAfter() : null;
        return retryAfter != null && retryAfter.compareTo(backoff) > 0 ? retryAfter : backoff;
    }

    private TokenSet submitMfaCode(Auth0Client client, PendingLogin pending, String code)
            throws IOException, AuthException, MfaCodeNeededException {
        markMfaCodeUsed(code);
        try {
            TokenSet result = client.submitMfaCode(pending, code);
            pendingLogin = null;
            loginSucceeded();
            return result;
        } catch (AuthException e) {
            if (e.getReason() == Reason.INVALID_MFA_CODE) {
                logger.debug("{}", e.getMessage());
                pendingCodeRejected = true;
                throw new MfaCodeNeededException(pending.getMfaType(), MfaCodeNeededException.State.REJECTED);
            }
            pendingLogin = null;
            throw e;
        } catch (MfaRequiredException e) {
            // A further factor after the first one; wait for its code
            PendingLogin next = e.getPendingLogin();
            pendingLogin = next;
            pendingCodeRejected = false;
            throw new MfaCodeNeededException(next.getMfaType(), MfaCodeNeededException.State.WAITING);
        } catch (IOException e) {
            // Whether or not Auth0 took the code, this login transaction cannot be resumed reliably
            pendingLogin = null;
            loginFailed(e);
            throw e;
        }
    }

    private void markMfaCodeUsed(String code) {
        if (!closed) {
            storage.put(KEY_USED_MFA_CODE, fingerprint(code));
        }
    }

    /**
     * A one-time code works once, but stays in the configuration after it was used. Remember the last code sent to
     * Auth0 so that a later login does not submit a stale code, which would count as a failed attempt.
     */
    private @Nullable String unusedMfaCode(String configured) {
        String code = configured.replaceAll("\\s", "");
        return code.isEmpty() || fingerprint(code).equals(storage.get(KEY_USED_MFA_CODE)) ? null : code;
    }

    private @Nullable TokenSet loadStoredTokens(String username) {
        String refreshToken = storage.get(KEY_REFRESH_TOKEN);
        String key = storage.get(KEY_DPOP_KEY);
        if (refreshToken == null || key == null) {
            return null;
        }
        if (!username.equals(storage.get(KEY_USERNAME))) {
            logger.debug("Stored tokens belong to another account, discarding them");
            clearTokens();
            return null;
        }
        try {
            return new TokenSet("", Instant.EPOCH, refreshToken, DPoPKey.decode(key));
        } catch (IllegalArgumentException e) {
            logger.debug("Stored DPoP key is unreadable, discarding the stored tokens", e);
            clearTokens();
            return null;
        }
    }

    /**
     * Saves the tokens of a new login, and when it was, since the refresh token expires a fixed time after that.
     */
    private void saveLogin(String username, TokenSet newTokens) {
        saveTokens(username, newTokens);
        if (!closed) {
            storage.put(KEY_LOGIN_ISSUED_AT, clock.instant().toString());
            renewalProblem = null;
        }
    }

    private void saveTokens(String username, TokenSet newTokens) {
        if (closed) {
            return;
        }
        tokens = newTokens;
        tokensUsername = username;
        storage.put(KEY_USERNAME, username);
        storage.put(KEY_REFRESH_TOKEN, newTokens.refreshToken());
        storage.put(KEY_DPOP_KEY, newTokens.key().encode());
    }

    private void clearTokens() {
        tokens = null;
        storage.remove(KEY_USERNAME);
        storage.remove(KEY_REFRESH_TOKEN);
        storage.remove(KEY_DPOP_KEY);
        storage.remove(KEY_LOGIN_ISSUED_AT);
    }

    static String fingerprint(String value) {
        try {
            return HexFormat.of()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
