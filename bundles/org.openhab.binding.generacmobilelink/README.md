# Generac MobileLink Binding

This binding communicates with the Generac MobileLink API and reports on the status of Generac manufactured generators, including versions resold under the brands Eaton, Honeywell and Siemens.

## Supported Things

### MobileLink Account

A MobileLink account bridge thing represents a user's MobileLink account and is responsible for authentication and polling for updates.

ThingTypeUID: `account`

### Generator

A Generator thing represents an individual generator linked to an account bridge. Multiple generators are supported.

ThingTypeUID: `generator`

## Discovery

The MobileLink account bridge must be added manually. Once added, generator things will automatically be added to the inbox.

## Thing Configuration

### MobileLink Account

| Parameter                | Description                                                                                                     |
|--------------------------|-----------------------------------------------------------------------------------------------------------------|
| username                 | The email address used to log in to the MobileLink app                                                          |
| password                 | The password used to log in to the MobileLink app                                                               |
| mfaCode                  | One-time code for accounts with multi-factor authentication, see below. Leave empty otherwise.                  |
| refreshInterval          | The frequency to poll for generator updates, minimum duration is 30 seconds                                     |
| refreshTokenLifetimeDays | How long a login lasts at MobileLink, in days (advanced, default 90). Only used for the `loginExpires` channel. |

**MobileLink accounts must have been migrated to the current Generac/ecobee login.**
If you have not logged in to the MobileLink app or website recently, do so once before configuring the binding.

The binding logs in the same way as the MobileLink mobile app, and identifies itself as that app: it uses the app's Auth0 client ID, user agents and Auth0 SDK information, since Generac offers no registration for other clients.
After the first login it keeps a refresh token in openHAB's storage and does not need to log in again, even after a restart, until MobileLink invalidates that token.
The refresh token and the private key it is bound to are stored unencrypted in `userdata/jsondb`, like other openHAB credentials; protect that directory and its backups accordingly.
Changing the username discards the stored token; deleting the bridge in the UI deletes it.

If MobileLink refuses the login, for example because of a wrong password or because it asks for a captcha, the bridge goes `OFFLINE (CONFIGURATION_ERROR)` and stops trying, so that repeated attempts cannot get the account locked.
Correct the configuration and save it to try again; in the UI, saving without changes also retries.
If MobileLink asks for a captcha, log in once through the MobileLink app or website first.
With a `.things` file, change a value (for example clear `mfaCode`) or disable and re-enable the bridge, since an unchanged file is not reloaded.
Communication errors take an online bridge offline after three failed polls in a row (a bridge that is not online yet, such as right after start-up, goes offline at the first one); it keeps trying, and logins that fail this way are spaced out from five minutes up to one hour (token refreshes from one minute up to one hour), or longer if MobileLink asks for it.

### Multi-Factor Authentication

If your MobileLink account uses multi-factor authentication, the bridge goes `OFFLINE (AUTHORIZATION_PENDING)` after accepting the password and tells you where to find the code:

- **Authenticator app:** enter the current code as `mfaCode` and save.
  You can also enter the code together with the email address and password when you first create the bridge, if you save within the code's validity period.
- **SMS or email:** the code is sent once the password has been accepted.
  Enter it as `mfaCode` and save within ten minutes.

If no code is entered within ten minutes, the bridge stops the login and says so; it does not start a new one (and send a new SMS or email) by itself.
Save the configuration to start a new login (see above for `.things` files).

A code is only asked for when the binding has to log in again, not on every restart.
Each code is used only once, so leaving an old code in the configuration is harmless: the bridge asks for a new one when it needs it.
Push notifications, passkeys and security keys cannot be used; switch the account to one of the factors above to use it with openHAB.

#### Renewing the Login

A login lasts 90 days at MobileLink, however often the binding refreshes its tokens; after that the bridge goes `OFFLINE (AUTHORIZATION_PENDING)` and asks for a code.
To renew the login at a time of your choosing instead, enter a new code as `mfaCode` and save while the bridge is online.
The bridge logs in again next to the current login and switches to the new one once it has succeeded; until then, and if the new login fails, it stays online with the current one, and the status description says what happened.

- **Authenticator app:** enter the current code and save.
- **SMS or email:** enter any new value (for example `renew`) and save; this starts the login and MobileLink sends a code.
  Enter that code as `mfaCode` and save within ten minutes.

Each entered code starts one attempt at most; to try again, enter a new one.

### Upgrading from Earlier Versions

Earlier versions logged in through the MobileLink website and kept its session cookie, logging in again whenever the session expired.
This version logs in like the mobile app and keeps a refresh token instead, which is what makes multi-factor authentication usable: a code is needed only for a new login, not every time a session expires.
The configuration parameters are unchanged: the existing `username` and `password` keep working.
Accounts with multi-factor authentication need one code on the first start, as described above.

### Generator

| Parameter   | Description                                                                  |
|-------------|------------------------------------------------------------------------------|
| generatorId | The ID of the generator, as found by discovery (the MobileLink apparatus ID) |

## Channels

### Account Channels

| Channel ID   | Item Type | Description                                                                                                                                                |
|--------------|-----------|------------------------------------------------------------------------------------------------------------------------------------------------------------|
| loginExpires | DateTime  | When the login is expected to expire (advanced): the time of the last login plus `refreshTokenLifetimeDays`. `UNDEF` until the binding has logged in once. |

Renew the login before this time to avoid an interruption, see [Renewing the Login](#renewing-the-login).

### Generator Channels

All channels are read-only.

| Channel ID           | Item Type                   | Description                       |
|----------------------|-----------------------------|-----------------------------------|
| heroImageUrl         | String                      | Hero Image URL                    |
| statusLabel          | String                      | Status Label                      |
| statusText           | String                      | Status Text                       |
| activationDate       | DateTime                    | Activation Date                   |
| deviceSsid           | String                      | Device SSID                       |
| status               | Number                      | Status                            |
| isConnected          | Switch                      | Is Connected                      |
| isConnecting         | Switch                      | Is Connecting                     |
| showWarning          | Switch                      | Show Warning                      |
| hasMaintenanceAlert  | Switch                      | Has Maintenance Alert             |
| lastSeen             | DateTime                    | Last Seen                         |
| connectionTime       | DateTime                    | Connection Time                   |
| runHours             | Number:Time                 | Number of Hours Run               |
| batteryVoltage       | Number:ElectricPotential    | Battery Voltage                   |
| hoursOfProtection    | Number:Time                 | Number of Hours of Protection     |
| signalStrength       | Number:Dimensionless        | Signal Strength                   |

## Full Example

### Things

```java
Bridge generacmobilelink:account:main "MobileLink Account" [ username="foo@bar.com", password="secret", refreshInterval=60 ] {
    Thing generator 123456 "MobileLink Generator" [ generatorId="123456" ]
}
```

### Items

```java
String GeneratorHeroImageUrl "Hero Image URL [%s]" { channel="generacmobilelink:generator:main:123456:heroImageUrl" }
String GeneratorStatusLabel "Status Label [%s]" { channel="generacmobilelink:generator:main:123456:statusLabel" }
String GeneratorStatusText "Status Text [%s]" { channel="generacmobilelink:generator:main:123456:statusText" }
DateTime GeneratorActivationDate "Activation Date [%s]" { channel="generacmobilelink:generator:main:123456:activationDate" }
String GeneratorDeviceSsid "Device SSID [%s]" { channel="generacmobilelink:generator:main:123456:deviceSsid" }
Number GeneratorStatus "Status [%d]" { channel="generacmobilelink:generator:main:123456:status" }
Switch GeneratorIsConnected "Is Connected [%s]" { channel="generacmobilelink:generator:main:123456:isConnected" }
Switch GeneratorIsConnecting "Is Connecting [%s]" { channel="generacmobilelink:generator:main:123456:isConnecting" }
Switch GeneratorShowWarning "Show Warning [%s]" { channel="generacmobilelink:generator:main:123456:showWarning" }
Switch GeneratorHasMaintenanceAlert "Has Maintenance Alert [%s]" { channel="generacmobilelink:generator:main:123456:hasMaintenanceAlert" }
DateTime GeneratorLastSeen "Last Seen [%s]" { channel="generacmobilelink:generator:main:123456:lastSeen" }
DateTime GeneratorConnectionTime "Connection Time [%s]" { channel="generacmobilelink:generator:main:123456:connectionTime" }
Number:Time GeneratorRunHours "Number of Hours Run [%d]" { channel="generacmobilelink:generator:main:123456:runHours" }
Number:ElectricPotential GeneratorBatteryVoltage "Battery Voltage [%d]v" { channel="generacmobilelink:generator:main:123456:batteryVoltage" }
Number:Time GeneratorHoursOfProtection "Number of Hours of Protection [%d]" { channel="generacmobilelink:generator:main:123456:hoursOfProtection" }
Number:Dimensionless GeneratorSignalStrength "Signal Strength [%d]" { channel="generacmobilelink:generator:main:123456:signalStrength" }

```

### Sitemap

```perl
sitemap generacmobilelink label="Generac MobileLink"
{
    Frame label="Generator Status" {
        Text item=GeneratorStatus
        Text item=GeneratorStatusLabel
        Text item=GeneratorStatusText
    }

    Frame label="Generator Properties" {
        Text item=GeneratorRunHours
        Text item=GeneratorHoursOfProtection
        Text item=GeneratorBatteryVoltage
        Text item=GeneratorSignalStrength
    }
}
```
