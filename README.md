# Ghostgram 13.5 Push & Login Fix V4

This unofficial workflow builds [Ghostgram on Telegram 13.5](https://github.com/ichmagmaus111/ghostgram/tree/3d21282cdfde03d8f0abf18cb98a35954b87b256) with Xcode 27.1. It includes the device build of GGXrayCore and compiles Notification Service from the same source revision as TelegramCore. Camera masks are disabled.

The workflow checks out the pinned Ghostgram source and submodules directly. See the [upstream source license](https://github.com/ichmagmaus111/ghostgram/blob/3d21282cdfde03d8f0abf18cb98a35954b87b256/LICENSE).

## Sign and verify on iPhone

- Download the V4 IPA from the workflow run. The app and notification extension carry ad hoc signatures with entitlement requests for LC Sign. A valid signing profile and certificate are required for installation.
- In LC Sign, retain the app ID `org.ghostgram.app`, the `org.ghostgram.app.NotificationService` extension, and the same provisioned App Group (`group.org.ghostgram.app`) in both targets. PasscodeCore uses the App Group as its shared Keychain access group. Set the app's APNs environment to match its provisioning profile. The workflow defaults to `production` and also accepts the Actions variable `GHOSTGRAM_APS_ENVIRONMENT=development`.
- Apply MasterSideloadFix as you did for the prior build. Both processes must resolve the same actual App Group container. A fallback folder inside the app's private sandbox cannot supply the extension with the push keys.
- To test with your own Telegram API application, run `python scripts/set-telegram-api.py input.ipa private.ipa` and sign the resulting IPA locally. The script prompts without echo. Keep this IPA private because the app and extension read the credentials from it. Without this step the build uses the same upstream public configuration as the prior build.
- Request a fresh login code and check the delivery method reported by Telegram. Send a message to the signed-in test device with Ghostgram closed and notification previews enabled. Confirm the sender and text on the banner, then confirm that the app can be reopened and Xray can connect.
