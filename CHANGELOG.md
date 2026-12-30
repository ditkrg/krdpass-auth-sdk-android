# Changelog

## [1.6.1] - 2026-12-30

### Fixed

- Fetching the signing keys now waits up to 10 seconds. The previous 500 ms limit made
  ID token checks fail on slow mobile networks.
- A signing key fetch that fails is reported as `network_error`, not as an invalid token.
- `refreshTokens` loads the signing keys before it spends the refresh token, so a network
  failure no longer loses the session.
- A code exchange or refresh is never sent twice when the connection drops midway.
- A JSON `null` in a token or user info response is read as absent, not as the text `null`.

### Changed

- Updated Nimbus JOSE + JWT to 10.10.

## [1.6.0] - 2026-08-18

Initial release.
