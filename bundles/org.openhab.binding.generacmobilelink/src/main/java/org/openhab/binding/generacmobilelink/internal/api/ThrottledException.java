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
package org.openhab.binding.generacmobilelink.internal.api;

import java.io.IOException;
import java.time.Duration;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * Auth0 answered with HTTP 429 or 503: it asks the client to slow down, possibly saying for how long.
 *
 * @author Chris Harris - Initial contribution
 */
@NonNullByDefault
public class ThrottledException extends IOException {
    private static final long serialVersionUID = 1L;

    private final transient @Nullable Duration retryAfter;

    public ThrottledException(String message, @Nullable Duration retryAfter) {
        super(message);
        this.retryAfter = retryAfter;
    }

    /**
     * @return how long Auth0 asked to wait (its {@code Retry-After} header), or null if it did not say
     */
    public @Nullable Duration getRetryAfter() {
        return retryAfter;
    }
}
