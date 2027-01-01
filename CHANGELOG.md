# Changelog

## [0.5.0](https://github.com/simonjanssen/oidc-mock/compare/v0.4.2...v0.5.0) (2027-01-01)


### ⚠ BREAKING CHANGES

* **openidconnect:** upgrade to latest alpha to replace chrono with jiff ([#36](https://github.com/simonjanssen/oidc-mock/issues/36))

### Bug Fixes

* **openidconnect:** upgrade to latest alpha to replace chrono with jiff ([#36](https://github.com/simonjanssen/oidc-mock/issues/36)) ([13d94c0](https://github.com/simonjanssen/oidc-mock/commit/13d94c012844b7cd03d30a1d94505bcbd4fd08bb))

## [0.4.2](https://github.com/simonjanssen/oidc-mock/compare/v0.4.1...v0.4.2) (2026-12-30)


### Bug Fixes

* **deps:** bump openidconnect + rsa ([#31](https://github.com/simonjanssen/oidc-mock/issues/31)) ([0d63898](https://github.com/simonjanssen/oidc-mock/commit/0d63898b4ef1aaa50d8aaa8345e5415c4a4f2347))

## [0.4.1](https://github.com/simonjanssen/oidc-mock/compare/v0.4.0...v0.4.1) (2026-12-20)


### Features

* **token:** add expires_in ([#27](https://github.com/simonjanssen/oidc-mock/issues/27)) ([8a91653](https://github.com/simonjanssen/oidc-mock/commit/8a916532306ade548eeecac8cfa132132a0d03d2))

## [0.4.0](https://github.com/simonjanssen/oidc-mock/compare/v0.3.0...v0.4.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* **api:** make crate internals private
* **errors:** replace `anyhow` with `AuthConfigError`
* **api:** builder takes `impl Into<String>`, validates client, audience and subject in `build()`
* **api:** simplify token methods to `access_token`, `id_token`, `*_claims` and `sign`
* **token:** add `azp`, `client_id` and `jti` claims

### Features

* **token:** add `azp`, `client_id` and `jti` claims ([21ecb37](https://github.com/simonjanssen/oidc-mock/commit/21ecb37032da07ad615b4db6d8d459967ff4f15b))


### Bug Fixes

* **server:** stop server when `AuthServer` is dropped ([21ecb37](https://github.com/simonjanssen/oidc-mock/commit/21ecb37032da07ad615b4db6d8d459967ff4f15b))


### Code Refactoring

* **api:** builder takes `impl Into<String>`, validates client, audience and subject in `build()` ([21ecb37](https://github.com/simonjanssen/oidc-mock/commit/21ecb37032da07ad615b4db6d8d459967ff4f15b))
* **api:** make crate internals private ([21ecb37](https://github.com/simonjanssen/oidc-mock/commit/21ecb37032da07ad615b4db6d8d459967ff4f15b))
* **api:** simplify token methods to `access_token`, `id_token`, `*_claims` and `sign` ([21ecb37](https://github.com/simonjanssen/oidc-mock/commit/21ecb37032da07ad615b4db6d8d459967ff4f15b))
* **errors:** replace `anyhow` with `AuthConfigError` ([21ecb37](https://github.com/simonjanssen/oidc-mock/commit/21ecb37032da07ad615b4db6d8d459967ff4f15b))

## [0.3.0](https://github.com/simonjanssen/oidc-mock/compare/v0.2.1...v0.3.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* support client credentials flow ([#18](https://github.com/simonjanssen/oidc-mock/issues/18))

### Features

* support client credentials flow ([#18](https://github.com/simonjanssen/oidc-mock/issues/18)) ([9c92723](https://github.com/simonjanssen/oidc-mock/commit/9c92723822f4b00d897607395eede6d91c1097f6))

## [0.2.1](https://github.com/simonjanssen/oidc-mock/compare/v0.2.0...v0.2.1) (2026-11-23)


### Bug Fixes

* **deps:** raise MSRV to 1.88 and update dependencies ([#14](https://github.com/simonjanssen/oidc-mock/issues/14)) ([270b9b4](https://github.com/simonjanssen/oidc-mock/commit/270b9b467a9dba56bd661dbc0f222e0d1124a34c))

## [0.2.0](https://github.com/simonjanssen/oidc-mock/compare/v0.1.0...v0.2.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* implement mock OIDC authorization server ([#6](https://github.com/simonjanssen/oidc-mock/issues/6))

### Features

* implement mock OIDC authorization server ([#6](https://github.com/simonjanssen/oidc-mock/issues/6)) ([d075aa8](https://github.com/simonjanssen/oidc-mock/commit/d075aa8b055f4d802acb6934539d320c662046d3))
