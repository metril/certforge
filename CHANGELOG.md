# Changelog

All notable changes to CertForge are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Releases from here on are cut and written by [release-please](https://github.com/googleapis/release-please) from commit messages on `main`; see docs/development.md#releases. Everything below "Pre-release history" predates that and was written by hand.

## [0.45.6](https://github.com/metril/certforge/compare/v0.45.5...v0.45.6) (2027-01-02)


### Bug Fixes

* **web:** keep a menu open when another list has just closed ([3d97d1d](https://github.com/metril/certforge/commit/3d97d1dec4fb7abee07916fa84322850bee8525d))
* **web:** keep menus open and show cut-off names in tables ([bee12d0](https://github.com/metril/certforge/commit/bee12d0732c18526c604190e74ef5490f7a91914))
* **web:** keep the focus ring of a truncated link visible ([17710d4](https://github.com/metril/certforge/commit/17710d45b6cc650fbc9c18cc0866480a967f7536))
* **web:** show cut-off names in tables ([6579a69](https://github.com/metril/certforge/commit/6579a699c535d895985694a0dbd6ad00b754adf7))

## [0.45.5](https://github.com/metril/certforge/compare/v0.45.4...v0.45.5) (2027-01-02)


### Bug Fixes

* **web:** address review of the dropdown and deployments changes ([dccc1fc](https://github.com/metril/certforge/commit/dccc1fcbddf585d12c25b91e9489c5ba8eaeef71))
* **web:** name the CertForge server where work runs on it ([b0946dd](https://github.com/metril/certforge/commit/b0946dd0b531adc35f8cb8f9547ef39b877c86a0))
* **web:** readable dropdowns and a clearer Deployments tab ([911cea4](https://github.com/metril/certforge/commit/911cea45301ae5f4b170080dec7b12973d34af2c))
* **web:** say what is really installed on the Deployments tab ([d3fd2dc](https://github.com/metril/certforge/commit/d3fd2dc18484c68e17adec7712ef9ddc304dfd7d))
* **web:** show the full text of truncated dropdown values ([a329654](https://github.com/metril/certforge/commit/a32965419b5ab71b387d01b73f5755a4224cc1ba))

## [0.45.4](https://github.com/metril/certforge/compare/v0.45.3...v0.45.4) (2027-01-02)


### Bug Fixes

* **deps:** upgrade the API code generator and runtime ([b40afd6](https://github.com/metril/certforge/commit/b40afd637ed5d2764e4ac4d8854237d46efd8ab2))
* **deps:** upgrade the API code generator and runtime ([7685cd0](https://github.com/metril/certforge/commit/7685cd001f367e4425cc45c3bb9a27351aee5a6d))

## [0.45.3](https://github.com/metril/certforge/compare/v0.45.2...v0.45.3) (2027-01-02)


### Bug Fixes

* **api:** set grantCount on the certificate detail response ([928c99c](https://github.com/metril/certforge/commit/928c99c68e124b72884268120fa5d646c85a00b4))
* **deps:** upgrade Go to 1.26.12 and Go modules for GO-2026-7049, 7051 and 7052 ([1ea7ba7](https://github.com/metril/certforge/commit/1ea7ba74bad544d3c0e2d04eb7ae9a6187c04d0e))
* **deps:** upgrade Go, web packages and CI tools ([0ec0ba8](https://github.com/metril/certforge/commit/0ec0ba829312391423a24bfadadedd8e96e9eebb))
* **deps:** upgrade web packages and clear npm audit ([86ea665](https://github.com/metril/certforge/commit/86ea665aacd81cffe7d62a54731718bbbdaa51da))
* show server-run targets in certificate deployments ([b487c6b](https://github.com/metril/certforge/commit/b487c6b31cc6e2ad8eebf7ae64a9a108df495c07))
* **web:** correct server-run rows on the certificate Deployments tab ([b820ab5](https://github.com/metril/certforge/commit/b820ab5af7a6fe45b34791ed59705c64f57a8442))
* **web:** correct the inlined-font check in the build ([471dc83](https://github.com/metril/certforge/commit/471dc8362280a8e7c199431438ad3176ca006913))
* **web:** keep controls the same size when their value changes ([2510a67](https://github.com/metril/certforge/commit/2510a67217a766778bf2ee954d75ba751959e4b8))
* **web:** keep fonts as files so the CSP allows them ([cf7a23b](https://github.com/metril/certforge/commit/cf7a23b09d240cae72cdefeeb63c5d72bd1000a5))
* **web:** keep inputs focused and controls stable and aligned ([0a2fe7b](https://github.com/metril/certforge/commit/0a2fe7b5775762ddbfa47d7bd38ec237e7f92dfa))
* **web:** keep inputs focused while typing ([0d11458](https://github.com/metril/certforge/commit/0d114587c404337be57558b2289131c03d18573a))
* **web:** line up fields and keep the remaining layouts still ([d082319](https://github.com/metril/certforge/commit/d082319f2561c4547b30a4bc8438220fbd8a2a51))
* **web:** list server-run grants on the certificate Deployments tab ([90f6524](https://github.com/metril/certforge/commit/90f6524a8f82af63d515c795d2390d77995878ac))
* **web:** stop page layouts shifting as values change ([b4b8896](https://github.com/metril/certforge/commit/b4b8896d43e35905333f0bda04a8c95eda8145aa))

## [0.45.2](https://github.com/metril/certforge/compare/v0.45.1...v0.45.2) (2026-12-04)


### Miscellaneous Chores

* release 0.45.2 ([ab1cd05](https://github.com/metril/certforge/commit/ab1cd050d7b27cc0de5b07106a9757ffc66f0ec6))

## [0.45.1](https://github.com/metril/certforge/compare/v0.45.0...v0.45.1) (2026-12-04)


### Bug Fixes

* **targets:** map credential fields onto REST secret ([3196d18](https://github.com/metril/certforge/commit/3196d185eb47dc9e2a9631c74aa447d5cae28704))
* **targets:** map credential fields onto REST secret ([5a728fa](https://github.com/metril/certforge/commit/5a728fa97424d47a07d1aaa017efc764eec01ed5))

## [0.45.0](https://github.com/metril/certforge/compare/v0.44.1...v0.45.0) (2026-12-04)


### Features

* **deploy:** generic REST API target ([b6d27dc](https://github.com/metril/certforge/commit/b6d27dc33ea5a3b3bfb81b6d4a780bc5490993fa))
* **deploy:** register REST target and add it to the API enum ([bb0f56b](https://github.com/metril/certforge/commit/bb0f56b71dcc9ee1217d4748f15d08684b6db687))
* **deploy:** REST target template engine ([af2c149](https://github.com/metril/certforge/commit/af2c149c8d4620ad0c86b60630f5a0d605f8bada))
* generic REST API deploy target ([48c9b8e](https://github.com/metril/certforge/commit/48c9b8eb5598c15f95403da27b61e6bc2c0a2c1c))
* **web:** collapsible step cards for REST target steps ([98e1a1d](https://github.com/metril/certforge/commit/98e1a1dc2939183929af3201ac2bdf48033bfa4e))
* **web:** HeadersField add label, case-sensitive names and external reset ([201b75e](https://github.com/metril/certforge/commit/201b75eff44a0f665c44f7b8b2c45cc1cac50ac2))
* **web:** recursive uiSchema routing for nested step objects ([51d1e72](https://github.com/metril/certforge/commit/51d1e72d545d4027bfbd539275fc9bddcc7f757a))
* **web:** REST extract variable editor ([8c0b084](https://github.com/metril/certforge/commit/8c0b084d34b2ba8bb8290f0012d18d654bf2c90a))


### Bug Fixes

* **deploy:** REST target encoding, pre-check tolerance, snippet redaction, multi-line vars ([4caa9f3](https://github.com/metril/certforge/commit/4caa9f3fd660a4731a83cc779ea9c99495688703))
* **web:** shorten REST target help to two sentences ([e1255d2](https://github.com/metril/certforge/commit/e1255d2b4803b299b053a22e475106a6862279ab))
* **web:** shorten REST target help under the length limit ([be18b1b](https://github.com/metril/certforge/commit/be18b1b36de2ab81d7c26ca8139f9e3aed70f654))
* **web:** type REST template names so the production build compiles ([854f8da](https://github.com/metril/certforge/commit/854f8dab8892e9392250774472238c1c67f02e07))

## [0.44.1](https://github.com/metril/certforge/compare/v0.44.0...v0.44.1) (2026-11-15)


### Bug Fixes

* **challenge:** apply configured resolvers to the dns-01 zone lookup ([55b7377](https://github.com/metril/certforge/commit/55b737709f3c251b51c13bceffbdddc80dd36ec9))
* **challenge:** apply configured resolvers to the dns-01 zone lookup ([4e37ca8](https://github.com/metril/certforge/commit/4e37ca8cac569b5893c6f5b1d5c40e664b558042))
* **deps:** bump Go to 1.26.11 for GO-2026-6859 ([e831b4a](https://github.com/metril/certforge/commit/e831b4ad021e19e92b6bd96d9124d24cdac2f1f8))
* **deps:** bump Go to 1.26.11 for GO-2026-6859 ([47e19bc](https://github.com/metril/certforge/commit/47e19bcc6631cff4a9934ca7a36ef0ac25115a06))

## [0.44.0](https://github.com/metril/certforge/compare/v0.43.1...v0.44.0) (2026-11-06)


### ⚠ BREAKING CHANGES

* **web:** the action form no longer has a target field
* **api:** device action configs no longer accept targetId; an incompatible step is 422
* **actions:** action config no longer accepts targetId

### Features

* **actions:** classify batchable post steps and plan merged tails ([a811f44](https://github.com/metril/certforge/commit/a811f448d477c12599d7d1c1ef431683748c0f9d))
* **actions:** device actions run on the grant's own target ([1c60267](https://github.com/metril/certforge/commit/1c602673c0fe4c73e362d9a6b4e0945fe11f9b4f))
* **agent:** restart each service once per reconcile run ([2f78d81](https://github.com/metril/certforge/commit/2f78d81029388773b84ca8f9ba153f0918392947))
* **api:** validate action kinds against the grant's target type ([f98d66e](https://github.com/metril/certforge/commit/f98d66e1d15efad767774c40162c339f24ea15b7))
* **db:** strip action targetId and drop cross-host steps ([9b6516a](https://github.com/metril/certforge/commit/9b6516a9436e98467a22549f518d05785de75fbb))
* **deploy:** run identical batchable post steps once per target ([7ae05aa](https://github.com/metril/certforge/commit/7ae05aa37f8ad785315b439300089afdb0206c70))
* **web:** actions no longer pick a target ([2f14424](https://github.com/metril/certforge/commit/2f14424c61b2c4a9ddae8c384b773f0d4c6f3f0b))
* **web:** add a restart step from the grant form in one click ([d0a1c9c](https://github.com/metril/certforge/commit/d0a1c9c03391047cb024b79de26267546361300d))
* **web:** offer only steps that fit the grant's target ([e544037](https://github.com/metril/certforge/commit/e5440377d6db76371281762770cec1f03227e54a))
* **web:** quick-add restart step reuses any action of that kind ([9601d1d](https://github.com/metril/certforge/commit/9601d1d5516426d9dc775728620cb732300b5437))


### Bug Fixes

* **db:** back up migrated step removals and audit them once ([f401ebe](https://github.com/metril/certforge/commit/f401ebe7b293884efccc1219926b96ce8c2568b9))
* **deploy:** make post-batch jobs unique per window ([de34f54](https://github.com/metril/certforge/commit/de34f54d2aad5681d0db4217d823a795cea7f0dc))
* **web:** quick-add restart step sends no targetId ([5ff80c3](https://github.com/metril/certforge/commit/5ff80c3f0f926b7501f2aeda7481ee6d94e786c9))

## [0.43.1](https://github.com/metril/certforge/compare/v0.43.0...v0.43.1) (2026-11-06)


### Bug Fixes

* **actions:** fail the GL.iNet reload when the certificate cannot be read ([ace0084](https://github.com/metril/certforge/commit/ace0084d118a085c42e71d81e56c027e1a0cac73))
* **actions:** reload GL.iNet nginx with SIGHUP and verify the served certificate ([68c6968](https://github.com/metril/certforge/commit/68c6968ec6a8c6a83c397d0a117d295b3725d46f))
* **actions:** reload GL.iNet nginx with SIGHUP and verify the served certificate ([1b53e32](https://github.com/metril/certforge/commit/1b53e328afa0e3c290a387f9cbfec02ad1f924cd))

## [0.43.0](https://github.com/metril/certforge/compare/v0.42.1...v0.43.0) (2026-11-06)


### Features

* **actions:** add a GL.iNet nginx restart action ([866bb5d](https://github.com/metril/certforge/commit/866bb5d0aae52ce32d3ce2d863ccb4577f644b2e))
* **deploy:** add a GL.iNet Comet KVM target type ([c7ab6fd](https://github.com/metril/certforge/commit/c7ab6fd5f7d2412b88bf55071aa5bd0e3ce61b54))
* **web:** GL.iNet Comet target and restart step ([04cdca1](https://github.com/metril/certforge/commit/04cdca1b807187bb2d2c1b4e21381954a4346414))


### Bug Fixes

* **issuance:** keep the policy renewal date for certs without SANs ([b414fbf](https://github.com/metril/certforge/commit/b414fbf84442395becb003a09be4bb18ab51be4c))
* **web:** show pending/due-now instead of "1 d ago" for next renewal ([94ee6e3](https://github.com/metril/certforge/commit/94ee6e3fee4f356c998cfa6ac53ac5a512d61e3d))
* **web:** use the next-renewal label on certificate cards ([c8c4fa4](https://github.com/metril/certforge/commit/c8c4fa4b02b4bb10ecb0fd6846c85f10ccd2f73c))

## [0.42.1](https://github.com/metril/certforge/compare/v0.42.0...v0.42.1) (2026-11-01)


### Bug Fixes

* **deps:** bump Go to 1.26.10 and x/net to v0.62.0 for govulncheck ([2fb6027](https://github.com/metril/certforge/commit/2fb6027d38b6ca992c03c21462b30f3386018d8e))
* **deps:** bump Go to 1.26.10 and x/net to v0.62.0 for govulncheck ([6900ac3](https://github.com/metril/certforge/commit/6900ac3354cbefe96651c3aa2d18f3a05d5860a7))

## [0.42.0](https://github.com/metril/certforge/compare/v0.41.2...v0.42.0) (2026-10-15)


### Features

* **deploy:** raise action.failed when a pre or post deploy action fails ([28e60fa](https://github.com/metril/certforge/commit/28e60fafe78552af982e16da7b5c1c46aa98261a))
* **notify:** add client.online, action.failed and cert.issuance_failed event kinds ([c33a836](https://github.com/metril/certforge/commit/c33a836d0c7769c92cb9924aa9b6afd25757a831))
* **notify:** client.online, action.failed and cert.issuance_failed alerts ([4fc7ec5](https://github.com/metril/certforge/commit/4fc7ec5d1e733ac0d7ff9c6b8d4cc91b42c1dc55))
* **notify:** raise cert.issuance_failed when a first issuance keeps failing ([ce1d2fe](https://github.com/metril/certforge/commit/ce1d2fe57c4cf1f0103a90029c6682c6b4465327))
* **notify:** raise client.online when an agent returns after an offline alert ([2432603](https://github.com/metril/certforge/commit/2432603f3e5fb87b1b8cd13449cc9a44294ce274))


### Bug Fixes

* **agents:** keep last_seen untouched until touch so client.online sees the real downtime; blame only the hook that failed ([31ddbd7](https://github.com/metril/certforge/commit/31ddbd75695fb33df3534e62056f016fac30821b))

## [0.41.2](https://github.com/metril/certforge/compare/v0.41.1...v0.41.2) (2026-10-15)


### Bug Fixes

* **web:** give the wizard Cancel button an outline like other Cancel buttons ([8af4856](https://github.com/metril/certforge/commit/8af4856a82e6c245ed81e3c97e07f12f0c090e0a))
* **web:** make the wizard Cancel button look like a button ([5212012](https://github.com/metril/certforge/commit/5212012dcdce65284a328a7119d8baf841415c06))

## [0.41.1](https://github.com/metril/certforge/compare/v0.41.0...v0.41.1) (2026-10-15)


### Bug Fixes

* **web:** hide coverage when the CA needs no verification ([8150b28](https://github.com/metril/certforge/commit/8150b28c32222825cd63c201960f77d86715d01c))
* **web:** let the certificate wizard cancel ([f8c9cdf](https://github.com/metril/certforge/commit/f8c9cdf8768d1d64749fff192483a96a6c2ea7e6))
* **web:** readable digests and installed notes, wizard Cancel, no coverage warning for private CAs ([4aafca2](https://github.com/metril/certforge/commit/4aafca20c7dcd0dcc492e9e928cb355cac6ebc8c))
* **web:** show full certificate digests and the whole installed note ([bac5892](https://github.com/metril/certforge/commit/bac5892d98b8d4ab539fb0efca7f817c0d64c700))

## [0.41.0](https://github.com/metril/certforge/compare/v0.40.0...v0.41.0) (2026-10-14)


### Features

* **deploy:** send deploy.drift when a server grant first drifts ([4d7d40f](https://github.com/metril/certforge/commit/4d7d40f1e4bb6f1165fe64872f60b462e1ecbf17))
* **metrics:** count deployment transitions and report inactive file watchers ([14c18e4](https://github.com/metril/certforge/commit/14c18e47fa07ed8876bcac8d98779bdb111218ef))
* **notify:** send agent drift and failed alerts when the state changes ([c03668e](https://github.com/metril/certforge/commit/c03668e6c7313d935c90de4f7cebc60a7cc5d462))
* prompt drift and failure alerts, transition and file-watch metrics ([9a7e176](https://github.com/metril/certforge/commit/9a7e1762b9a9f027345ce5f2a53eeaa6d6fc1556))

## [0.40.0](https://github.com/metril/certforge/compare/v0.39.0...v0.40.0) (2026-10-14)


### Features

* link every referenced object ([3e4a6cc](https://github.com/metril/certforge/commit/3e4a6cc8e543f1e67e39fd86cab70e59615ce405))
* list what uses a deploy or DNS credential ([e85a8de](https://github.com/metril/certforge/commit/e85a8dedb3ec89df8148b29599e684ade7f4e0d9))
* **web:** EntityLink and ?edit= on DNS credentials ([c5cf6b8](https://github.com/metril/certforge/commit/c5cf6b8ad19bb43e1f5cd589bb49d9b30ba8a425))
* **web:** link audit and activity resources and actors ([76e50f9](https://github.com/metril/certforge/commit/76e50f97b2d338d398896d43d84f6273744979df))
* **web:** link plain-text references through EntityLink ([f83147f](https://github.com/metril/certforge/commit/f83147fd431c79befa0505b71aee0dc40f378c8a))
* **web:** link site names to the Sites sheet ([8e43590](https://github.com/metril/certforge/commit/8e43590594d66149bb131220b18d58ba23bc67a6))
* **web:** show where a certificate is used in its header ([9ab2f5c](https://github.com/metril/certforge/commit/9ab2f5c9ebc0af4f69cdef769a95a6fff920712c))


### Bug Fixes

* **api:** allow the generated Id field in the DNS credential usage response ([a88622a](https://github.com/metril/certforge/commit/a88622aa847f21f3c65d0ecc14423be219224b4c))
* **api:** document the 400 on the deploy target list ([54aaf22](https://github.com/metril/certforge/commit/54aaf22cef1f5a6d49d833e3bc9a4b574bf200ce))
* **web:** do not open the DNS credential sheet for a reader ([e2b0db9](https://github.com/metril/certforge/commit/e2b0db948603122f175f9d8ace5ab8e354ea7aff))
* **web:** open a non-private CA's sheet from a CA link ([c1aba44](https://github.com/metril/certforge/commit/c1aba446c4420e4a7bd6e819b2f7c7149da9143d))

## [0.39.0](https://github.com/metril/certforge/compare/v0.38.0...v0.39.0) (2026-10-14)


### Features

* **agents:** file watch setting, watcher health and Client.fileWatch ([74aaa99](https://github.com/metril/certforge/commit/74aaa99b1f82e5f7c738c2c84d67507730f362b5))
* **agent:** watch installed certificate files and report watcher health ([e009e73](https://github.com/metril/certforge/commit/e009e73ce0d24a3e60ecdaf44a026e1db823e3ed))
* **agent:** watch installed files and cache digests ([7ba7e36](https://github.com/metril/certforge/commit/7ba7e36c7ff08cec6e2350fe91900fbf4f8ec7c3))
* **api:** check-now webhook for server grants ([719cc5b](https://github.com/metril/certforge/commit/719cc5b699f8bd33997a7e26b8b3f0f6b3071af1))
* **api:** check-now webhook per server grant ([dd79e88](https://github.com/metril/certforge/commit/dd79e886b14d094230c5ae42ab3bfbc3e2c34b9c))
* **api:** list grants across agent and server with filters ([44d33c3](https://github.com/metril/certforge/commit/44d33c35f680e372f4442161b6f8d085b4ecf893))
* **deploy:** schedule the grant check after each deploy with a per-grant delay ([0671c7c](https://github.com/metril/certforge/commit/0671c7c77df99fcae77e269895e84dfb5e5ceea0))
* **deploy:** verify server grants right after each deploy ([5bf29e6](https://github.com/metril/certforge/commit/5bf29e6d856a0541588c983cb5b25d7def02a611))
* **web:** check hook popover on server grants ([9f14abc](https://github.com/metril/certforge/commit/9f14abc76fd5db06ee59f53207ce16506810b613))
* **web:** file watch setting and watcher health in the client header ([3a28bbe](https://github.com/metril/certforge/commit/3a28bbee26f6705fb6bfa22a72376eb5c7d35968))
* **web:** grants popover on certificate and client lists ([1631a70](https://github.com/metril/certforge/commit/1631a70a5eba5e55702155e1384849ac9b42608e))
* **web:** navigate from resources to their grants ([ec740c8](https://github.com/metril/certforge/commit/ec740c825cc94f1346a9c22bc4d4072811e19646))
* **web:** navigate from targets, layouts, actions and lists to their grants ([b36925a](https://github.com/metril/certforge/commit/b36925a44293f53fcc62836540f6e9229d113b4a))
* **web:** post-deploy check delay in the server grant verify section ([1906706](https://github.com/metril/certforge/commit/1906706ce3138398e3a5a22579cbf7e575cfad94))


### Bug Fixes

* **agent:** re-add recreated watch dirs, say pull mode, and document connect-time setting ([c70dc42](https://github.com/metril/certforge/commit/c70dc42395cd92e6c1f386276acbc880f8207e1c))
* **api:** defer the check token FK, back up the table, lint the test ([5c6c823](https://github.com/metril/certforge/commit/5c6c823e377b9f21a333ce20d4cd142414fbd003))
* **api:** scope check hook audit to the org and reject removed grants ([d10f32c](https://github.com/metril/certforge/commit/d10f32c9e59b65390ba5959977a6978cf9369aa2))
* **backup:** restore pre-00036 archives without grant_check_tokens ([8222834](https://github.com/metril/certforge/commit/8222834d513e81ea5193b039a96bb1f9e72516b9))
* **web:** keep the file watch help text under the length cap ([ba9f3b4](https://github.com/metril/certforge/commit/ba9f3b48e5362ff72144652b16fc9e416fe6ff65))
* **web:** two-sentence help text for the file watch setting ([22b8d94](https://github.com/metril/certforge/commit/22b8d94ef6f1e5be08c983fb12f7e96e6c4b1bb2))

## [0.38.0](https://github.com/metril/certforge/compare/v0.37.0...v0.38.0) (2026-10-14)


### Features

* **web:** deploy targets as full pages (new, edit, tabbed detail) ([a92700c](https://github.com/metril/certforge/commit/a92700cf623dd1ae2cf45eaa1d7d1b7c98ef5755))
* **web:** file layouts as full pages ([ff9acd5](https://github.com/metril/certforge/commit/ff9acd589fb9a7423094e5ca755ea5620e047862))
* **web:** full-page editors for targets, layouts, monitors and CA detail ([dd1ebd1](https://github.com/metril/certforge/commit/dd1ebd1eaa3b29f94c90baf0a14ac56ab2bce5a6))
* **web:** monitors as full pages ([4fe848f](https://github.com/metril/certforge/commit/4fe848fed73c90147cb031b1883123cab8ce4f67))
* **web:** private CA detail as a tabbed page; docs for Phase 2 ([b940828](https://github.com/metril/certforge/commit/b9408281463e6fc27a2b4dbb53332c2714c4da75))
* **web:** shared NavGuard and FormPage for full-page editors ([212dc6e](https://github.com/metril/certforge/commit/212dc6ee343284cceed65e4af602f1c8ef5bf31c))


### Bug Fixes

* **web:** monitor pages review follow-ups ([aecf066](https://github.com/metril/certforge/commit/aecf06639e870400c1fbe4df03fa3d2c34a7b6b1))
* **web:** target pages review follow-ups ([050d3ba](https://github.com/metril/certforge/commit/050d3ba46ed90122501134de74339a2648efeea4))

## [0.37.0](https://github.com/metril/certforge/compare/v0.36.2...v0.37.0) (2026-10-14)


### Features

* **web:** sheet size prop, scrolling SheetBody and fixed header/footer ([806720c](https://github.com/metril/certforge/commit/806720c90e24e4dcb1aa2f2934cde0d19e7b918e))
* **web:** wider sheets with fixed chrome and two-column fields ([b2e38b7](https://github.com/metril/certforge/commit/b2e38b7035e02a3d8d0036a2d59c8fd568bc441c))
* **web:** wider sheets with sectioned two-column fields ([ab28e7a](https://github.com/metril/certforge/commit/ab28e7a2709e144af98681716380675650f0837f))

## [0.36.2](https://github.com/metril/certforge/compare/v0.36.1...v0.36.2) (2026-10-14)


### Bug Fixes

* **web:** open the full group list in a scrollable popover ([006169c](https://github.com/metril/certforge/commit/006169c6076c0aaf5dd20a5653b9a6272b181ef9))
* **web:** open the full group list in a scrollable popover ([7895cad](https://github.com/metril/certforge/commit/7895cad5acef85bdf1f6754bea16066260130b5c))

## [0.36.1](https://github.com/metril/certforge/compare/v0.36.0...v0.36.1) (2026-10-13)


### Bug Fixes

* **web:** show every OIDC group in the users table ([a3ed032](https://github.com/metril/certforge/commit/a3ed03299c1556dbf4d261682bd7ed204723ad2f))
* **web:** show every OIDC group in the users table ([8014aca](https://github.com/metril/certforge/commit/8014acaab0fd2909273322a8f38ffc14e81cebf1))

## [0.36.0](https://github.com/metril/certforge/compare/v0.35.0...v0.36.0) (2026-10-13)


### Features

* **deploy:** restarts are explicit actions; pikvm_restart kind; migration adds restart steps ([785b64f](https://github.com/metril/certforge/commit/785b64f3d614bfb00dfbd4a825ad70f8765a1b67))
* **web:** pikvm_restart kind and a missing-restart hint on grants ([e34a788](https://github.com/metril/certforge/commit/e34a78881b0eb9130af3e49ab0616bfc368b7eca))


### Bug Fixes

* **db:** 00034 Down also drops migrated pfSense restart actions from groups ([c6f76d9](https://github.com/metril/certforge/commit/c6f76d96e8f3865ccb720372235e358b28de042a))

## [0.35.0](https://github.com/metril/certforge/compare/v0.34.0...v0.35.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* **api:** /orgs/{orgId}/hooks is replaced by /actions and /action-groups; grants take steps instead of hookIds/postAction

### Features

* **actions:** action kind registry, schemas and step expansion ([e8112f9](https://github.com/metril/certforge/commit/e8112f93cf82d84903e7ada228e2096cd6cb4531))
* **agents:** build agent hook specs from grant action steps ([3aaa003](https://github.com/metril/certforge/commit/3aaa0036f10ea5715ecaae7bea7f895143bff1e0))
* **api:** actions, action groups and grant steps replace hooks and post actions ([6f70db9](https://github.com/metril/certforge/commit/6f70db9411773af20aee1f274ea059a682644538))
* **db:** unify hooks and post actions into actions, action groups and grant steps ([f21bfcb](https://github.com/metril/certforge/commit/f21bfcb48985b8bba97e0b09f160767a8d59f5a7))
* **deploy:** run grant action steps around server deploys ([a9a4e29](https://github.com/metril/certforge/commit/a9a4e291d568222e7639964669c609770049b65b))
* **web:** actions and action groups library ([4e6a666](https://github.com/metril/certforge/commit/4e6a666c20f9abbc010306d97f2f062387ed47ee))
* **web:** ordered action steps on grants ([0bca4c1](https://github.com/metril/certforge/commit/0bca4c1f8134f11b2108b3eac2938fdb1f9daf4c))


### Bug Fixes

* **actions,backup:** pfSense service key grammar; restore pre-0033 archives ([8f255f2](https://github.com/metril/certforge/commit/8f255f23efed0619008b7d465200e3a94824258d))
* **actions:** optional only for server-run kinds; steps cannot cross orgs; group edits cannot break grants ([3a9bfea](https://github.com/metril/certforge/commit/3a9bfea658b220a07826ef8ca70ce4dfff1a2ece))
* **backup:** cover actions and action groups; update tests for steps ([3084b69](https://github.com/metril/certforge/commit/3084b69a03a8f51e73a4236e5df6bb4c2c62a13a))
* **db:** GIN index on grant steps ([5643b8b](https://github.com/metril/certforge/commit/5643b8bdacbcf739fa8c036c2505052acb5e3edd))
* **deploy:** only a post-deploy pfSense restart step replaces the built-in restart ([5b3b7ab](https://github.com/metril/certforge/commit/5b3b7abf0600a9e89f38334df4fd0ba7cd127de4))
* **web:** steps picker filters groups by side and warns on disallowed restarts; no Optional for agent kinds ([c229976](https://github.com/metril/certforge/commit/c22997623829d7793431f011504da306d99e31d3))

## [0.34.0](https://github.com/metril/certforge/compare/v0.33.0...v0.34.0) (2026-10-13)


### Features

* **deploy:** PiKVM / GL.iNet Comet target type ([254434b](https://github.com/metril/certforge/commit/254434b8293229d5d5968fcff70925787c4d5b7d))
* **ssh:** passphrase-protected private keys; validate keys at save time ([ad3aa2b](https://github.com/metril/certforge/commit/ad3aa2b353fe729660c8293153a6f8cd84417670))
* **web:** PiKVM target type, passphrase-protected keys ([b9c894d](https://github.com/metril/certforge/commit/b9c894df5474c8f07ccd58e0269d1ecd8b3a1145))
* **web:** show credential-supplied fields read-only on the target form ([0c695fd](https://github.com/metril/certforge/commit/0c695fdf3b0d82f4b512990c78f06011719a9d74))


### Bug Fixes

* **web:** no Optional marker on credential-supplied fields ([c9a82c2](https://github.com/metril/certforge/commit/c9a82c2befa4396274d8b25fe7e064fa6503f3bd))

## [0.33.0](https://github.com/metril/certforge/compare/v0.32.0...v0.33.0) (2026-10-13)


### Features

* **api:** configurable verify interval and auto-remediation attempt cap ([5841dc9](https://github.com/metril/certforge/commit/5841dc9cf1def437edfbd201e69cca33d99847c8))
* **web:** verify check interval and auto-remediation attempts setting ([d2d42ce](https://github.com/metril/certforge/commit/d2d42ce0c21a6f1c6edf3808ca6ff9472ac2d2a9))


### Bug Fixes

* **api:** audit the verify interval on grant changes ([4425301](https://github.com/metril/certforge/commit/4425301eec1b01a3a081ae8ecd049356b6da0232))

## [0.32.0](https://github.com/metril/certforge/compare/v0.31.0...v0.32.0) (2026-10-13)


### Features

* **api:** verify endpoint and autoRemediate for server grants ([80dabbf](https://github.com/metril/certforge/commit/80dabbfadb58873ce83a00898fd8bfdc1ae0a83c))
* **db:** server_deployments drift status, flap guard columns, grant-owned monitors ([226f7ed](https://github.com/metril/certforge/commit/226f7ede8ee99d66432890a88b9260a8ce4f5c5c))
* **deploy:** detect server grant drift from grant monitors and auto-remediate ([2517935](https://github.com/metril/certforge/commit/25179356f1e6a2709c69b52880c5e7c5fb586187))
* **web:** verify endpoint, autoRemediate and drift chip for server grants ([4d475fc](https://github.com/metril/certforge/commit/4d475fcb3b3b5ba17f43775545123897f8ab3bc8))


### Bug Fixes

* **api:** alerts:write only when a server grant's verify endpoint changes ([a9696e0](https://github.com/metril/certforge/commit/a9696e0d88a755187b249855148b795fe1a9961c))
* **db:** grant monitor foreign key is deferrable; errors.Is in drift handler ([9a88a6d](https://github.com/metril/certforge/commit/9a88a6d2cd5196697aea915be7d2b21ec0a1c749))
* **deploy:** one drift audit per episode; ignore mismatches while a new version is pending ([6c379bb](https://github.com/metril/certforge/commit/6c379bb93ce427b3c7f7051e11cc12b2c7099b56))
* **web:** grant-owned monitors open a read-only sheet instead of a dead row ([5047273](https://github.com/metril/certforge/commit/5047273798e2886c6bd89fe28a8b10ef70463ada))

## [0.31.0](https://github.com/metril/certforge/compare/v0.30.0...v0.31.0) (2026-10-13)


### Features

* **api:** fetch a server's SSH host key ([5440f89](https://github.com/metril/certforge/commit/5440f8901ff35da7362ace5ebb65a4667975da8d))
* **web:** fetch the SSH host key from the target form ([69a20fa](https://github.com/metril/certforge/commit/69a20fad5737660dc17175b0761086549b2c6c3e))
* **web:** one PiKVM preset with the kvmd nginx paths; files and commands behind Custom ([fd59d39](https://github.com/metril/certforge/commit/fd59d39450bd5e036ce83fcbc1baa46e9863a1f0))
* **web:** paste, upload or drop the SSH private key ([eeff70a](https://github.com/metril/certforge/commit/eeff70a109ae912481a9e8b38a3f4657606483d6))
* **web:** structured Files editor for SSH targets ([d33246d](https://github.com/metril/certforge/commit/d33246d1aedb21508d0ae30aa6bfa2065087be6a))


### Bug Fixes

* **deploy:** load the private key for ssh targets whose files need it ([af77d0e](https://github.com/metril/certforge/commit/af77d0e02cd4157e8089e3566483153bd24af110))
* **web:** Enter keeps the matching content name; files errors show once ([1748103](https://github.com/metril/certforge/commit/174810366f3721c4343e924da7e90eff472126cd))
* **web:** host key fetch needs delivery:write only; show kvm preset files to viewers ([1ae778b](https://github.com/metril/certforge/commit/1ae778b01e40a49da8c2d064914277590d6edd35))
* **web:** keep the host key help within two sentences ([04903f7](https://github.com/metril/certforge/commit/04903f7b81b486c4dc8047d70c4fc6aeffc1a7cc))
* **web:** shorten the host key trust help ([9d98714](https://github.com/metril/certforge/commit/9d987147902ae683077d74026278c3acb98d4ab9))

## [0.30.0](https://github.com/metril/certforge/compare/v0.29.1...v0.30.0) (2026-10-12)


### Features

* **deploy:** choose which pfSense services to restart per grant ([f11c3ef](https://github.com/metril/certforge/commit/f11c3efc6707a91c4fcedf0894446ef41b8f67a1))
* **deploy:** choose which pfSense services to restart per server grant ([2b75220](https://github.com/metril/certforge/commit/2b75220f5052cf6c2d1a17852f240f77e20b7587))
* **web:** choose pfSense services to restart in the server grant form ([8189cf9](https://github.com/metril/certforge/commit/8189cf9c974812aac5e561e671b3fbb92dca3ac9))


### Bug Fixes

* **web:** keep Save disabled until deploy targets load ([27123b7](https://github.com/metril/certforge/commit/27123b7e6a5cc561d0a1380fa8c40c360c66fc35))
* **web:** start the pfSense restart mode from the target's restartServices ([9a6e895](https://github.com/metril/certforge/commit/9a6e895766148d778ee1076206f58cd52494a89d))

## [0.29.1](https://github.com/metril/certforge/compare/v0.29.0...v0.29.1) (2026-10-12)


### Bug Fixes

* **deploy:** tolerate base64 and untagged PHP output from pfSense ([1971a57](https://github.com/metril/certforge/commit/1971a57b9cf480289b1486ffeec6db417c418140))
* pfSense PHP output handling and server grant row layout ([1ababda](https://github.com/metril/certforge/commit/1ababdabb0de1abd651cf5a215dae6483eff656a))
* **web:** give the server grant status column room for its deploy time ([6b06558](https://github.com/metril/certforge/commit/6b065588d6ffccd50bccfe712a2701958f786df0))
* **web:** wrap the pfSense usage error inside the grant row ([4427cfb](https://github.com/metril/certforge/commit/4427cfb582c55354f7295cb6c42e51b22e969679))

## [0.29.0](https://github.com/metril/certforge/compare/v0.28.4...v0.29.0) (2026-10-12)


### Features

* **deliver:** run a grant's post action on a pfSense firewall ([7876c43](https://github.com/metril/certforge/commit/7876c431e69146dad6cb0415b7e7ef9b893065eb))
* **deploy:** restart the pfSense services that use a certificate, and pfSense post actions ([0e16e45](https://github.com/metril/certforge/commit/0e16e454121e3925bb71d9059c047795d2aeb094))
* **deploy:** restart the pfSense services that use the certificate ([42b8275](https://github.com/metril/certforge/commit/42b82759bc6fc108e5719f260bdaa60eab68d62a))
* **web:** pfSense post action kind and certificate usage on pfSense grants ([abc4e67](https://github.com/metril/certforge/commit/abc4e67101809d93a8b771218003ddd7e2312d71))


### Bug Fixes

* **deploy:** let the pfSense post action outlast the target's HTTP timeout ([dad5fa4](https://github.com/metril/certforge/commit/dad5fa48c2a4aeefa18fda0c255a60a2955a6116))

## [0.28.4](https://github.com/metril/certforge/compare/v0.28.3...v0.28.4) (2026-10-12)


### Bug Fixes

* **deploy:** restart the pfSense WebGUI after deploying its certificate ([c4075ff](https://github.com/metril/certforge/commit/c4075ff4c4e84ef2fda6fac55cdba644b7ecb0df))
* **deploy:** restart the pfSense WebGUI after deploying its certificate ([6731281](https://github.com/metril/certforge/commit/67312819a4906eeb3bc18ad097ac28556cd500c7))

## [0.28.3](https://github.com/metril/certforge/compare/v0.28.2...v0.28.3) (2026-10-12)


### Bug Fixes

* **deploy:** lowercase the Nexus device error ([265429c](https://github.com/metril/certforge/commit/265429c4bf2e6c7882139dee75a0f7bd71d7e378))
* **deploy:** talk to pfSense through Netgate Nexus ([d81149c](https://github.com/metril/certforge/commit/d81149c4393eb1a068cc9a35d569e92cbe28415a))
* **deploy:** talk to pfSense through Netgate Nexus ([58afb0b](https://github.com/metril/certforge/commit/58afb0b812816b77069df14e2e730276f60fa716))

## [0.28.2](https://github.com/metril/certforge/compare/v0.28.1...v0.28.2) (2026-10-12)


### Bug Fixes

* **web:** choose the certificate authority on the Names step ([8c742cb](https://github.com/metril/certforge/commit/8c742cb6a6fe104b37597d2d0fee107912e05273))
* **web:** choose the certificate authority on the Names step ([650f1fa](https://github.com/metril/certforge/commit/650f1fa7ebf392220eb63690f0cad9d3daf6d8db))
* **web:** keep schema field order so Username precedes Password ([a6f5736](https://github.com/metril/certforge/commit/a6f5736155c805d9be9fe517611ee2a66e829869))
* **web:** keep schema field order so Username precedes Password ([3e4372c](https://github.com/metril/certforge/commit/3e4372cbb37b26ec4bfa65dc859c27010eb8e840))

## [0.28.1](https://github.com/metril/certforge/compare/v0.28.0...v0.28.1) (2026-10-12)


### Bug Fixes

* **web:** keep mobile card lists from widening past the viewport ([72b0f8a](https://github.com/metril/certforge/commit/72b0f8a960598c6d4308ae7db630dced78251d9f))
* **web:** stop card lists from causing horizontal scroll on narrow screens ([f1f5f8d](https://github.com/metril/certforge/commit/f1f5f8d0363b4c894749f11f37223e6313340e6a))
* **web:** stop long target details widening the mobile target list ([2f8a02e](https://github.com/metril/certforge/commit/2f8a02ee338af7dab2881f686fa17f9fc4e50a78))

## [0.28.0](https://github.com/metril/certforge/compare/v0.27.1...v0.28.0) (2026-10-12)


### Features

* **adcs:** parse template subject, key algorithm, provider and EKU requirements ([74fdaf3](https://github.com/metril/certforge/commit/74fdaf3591d5d4957a81c15a672fe1c74d3d3c79))
* **adcs:** report template requirements and allowed key types from the probe ([29c4741](https://github.com/metril/certforge/commit/29c47411b81c8fc82e8eb70d012ee908d71da9be))
* **adcs:** show template requirements and limit key types to the template ([37a9d72](https://github.com/metril/certforge/commit/37a9d72b6f3059d5b57125e6959998b12161fe37))
* **web:** show AD CS template requirements and limit key types to the template ([5be1769](https://github.com/metril/certforge/commit/5be1769e534d7944b4ff3008b8b9e6086b0564dc))


### Bug Fixes

* **adcs:** reject keys below the template's minimum size before enrolling ([d32f27f](https://github.com/metril/certforge/commit/d32f27ff5b161e42e56d06916dea803b6237414f))
* **adcs:** reject keys below the template's minimum size before enrolling ([4b721da](https://github.com/metril/certforge/commit/4b721da14a8f2e98ee8b6120acb41e46af0e73ad))
* **adcs:** report the CA's error code behind policy-module denials ([44e0ed4](https://github.com/metril/certforge/commit/44e0ed41a337e238574567bc75c13832e6d35e0b))
* **adcs:** report the CA's error code behind policy-module denials ([540ba32](https://github.com/metril/certforge/commit/540ba32edcda9b2467b676e95a7a19b7a54dd9ec))
* **adcs:** treat legacy CSP templates with no algorithm as RSA-only ([7be8107](https://github.com/metril/certforge/commit/7be81071821239890d805c1948e3624f9721eb5e))
* **web:** deploy target row actions and sheet header overlap ([de3986e](https://github.com/metril/certforge/commit/de3986ec473aa7dad41c5c1c9f34104f34bcb703))
* **web:** disable AD CS templates with unmet blocking requirements and start key type at an allowed one ([ee2a7b9](https://github.com/metril/certforge/commit/ee2a7b9265f00d7b20d1250a0f83378595733417))
* **web:** keep the target sheet's Edit button clear of the close button ([ad5bb55](https://github.com/metril/certforge/commit/ad5bb55010165fcf5155a10642cf29a22ff9cbb0))
* **web:** widen the deploy targets actions column to fit the grants button ([bdd89c8](https://github.com/metril/certforge/commit/bdd89c847f2f93a1fec42204f9853f99a4ba8bb3))

## [0.27.1](https://github.com/metril/certforge/compare/v0.27.0...v0.27.1) (2026-10-12)


### Bug Fixes

* **adcs:** enroll with the WSTEP request format Windows CES expects ([b9faf1b](https://github.com/metril/certforge/commit/b9faf1bdc50d23251c719fcbdee665c5999410ed))
* **adcs:** report pending and denied CES replies that carry a CMC token ([e0a5dcd](https://github.com/metril/certforge/commit/e0a5dcd1cfc58dd078ec584c9ea258b58ed09be4))
* **adcs:** send WSTEP enrollment requests in the format CES expects ([8ce3589](https://github.com/metril/certforge/commit/8ce3589ef55f34ef4cfe7e5ee5ab815fef846a49))
* **adcs:** show the server's reason when authentication fails ([306b0e3](https://github.com/metril/certforge/commit/306b0e3bd8d4f072270f642f7d4dd8ed5e758d98))

## [0.27.0](https://github.com/metril/certforge/compare/v0.26.0...v0.27.0) (2026-10-12)


### Features

* **api:** fetch a server's TLS certificate chain ([c922d33](https://github.com/metril/certforge/commit/c922d332f44c8b8ef577d85973a83aef9f269eb5))
* **web:** CA bundle input with upload, fetch from server and saved CAs ([cf1349c](https://github.com/metril/certforge/commit/cf1349c831c85052d693b885ac957e5dd465dcd6))
* **web:** upload, fetch or reuse CA certificates for TLS trust ([89034bd](https://github.com/metril/certforge/commit/89034bddf6f7c4cb8cef5c015979657dbc227622))


### Bug Fixes

* **issuers:** validate the ACME trust bundle as a CA bundle ([9d59459](https://github.com/metril/certforge/commit/9d59459333470d353e4667119c8e073f6dfc19cc))
* **targets:** CA certificate fields accept multi-line PEM ([524e6c5](https://github.com/metril/certforge/commit/524e6c5e8ec491f457f5cbc1f20068f95fde1f5c))
* **web:** clear fetched certificate picks when fetching again ([9be2e58](https://github.com/metril/certforge/commit/9be2e58ef13e1675e640558433afd01abd52ecac))

## [0.26.0](https://github.com/metril/certforge/compare/v0.25.0...v0.26.0) (2026-10-12)


### Features

* **adcs:** load templates from the CA and test the connection ([f445e3f](https://github.com/metril/certforge/commit/f445e3fa6f1b2cfe5b1bf693a1d4715e8a15c632))
* **adcs:** template probe endpoint with shared template rules ([6b6e427](https://github.com/metril/certforge/commit/6b6e427d640cd5d0acb8aca9da010223f95b9048))
* **api:** deploy credentials endpoints and credential resolution ([db32dbc](https://github.com/metril/certforge/commit/db32dbc1bda703a32c9d23a5e8943b790e530b53))
* **authz:** deploy credential permissions ([2feada6](https://github.com/metril/certforge/commit/2feada64e22893772f9ddea651fd9558283fd50f))
* **db:** deploy_credentials table and queries ([9fad5b5](https://github.com/metril/certforge/commit/9fad5b5f8107690d677e6ec3a3d2efc309d5c0e5))
* **delivery:** attach deploy credentials to targets ([b23c5a5](https://github.com/metril/certforge/commit/b23c5a5fc8c3c507aa5ec817fd5214b69dc493ba))
* **delivery:** reusable deploy credentials ([fc7ad52](https://github.com/metril/certforge/commit/fc7ad527e9476545e3ed0756fff9e2239a1f62bf))
* **kek:** rewrap deploy credential secrets ([a67c8cf](https://github.com/metril/certforge/commit/a67c8cfc18b7d88e5961df8c394eb2156df436d8))
* **targets:** deploy credential kinds and resolve ([69fc8b8](https://github.com/metril/certforge/commit/69fc8b855c06add3a90ab6c4c08e709468ca1911))
* **web:** AD CS template picker and CA test ([e804cfa](https://github.com/metril/certforge/commit/e804cfaf12b39aa85963fa4d3dda1932f5c6730f))
* **web:** attach saved credentials to deploy targets ([a45cd52](https://github.com/metril/certforge/commit/a45cd520e4a028c06e5aa507b59655a4bf5b19be))
* **web:** deploy credentials tab ([458eb93](https://github.com/metril/certforge/commit/458eb9379f35a008059dd3cfa30364aa5bf2a10e))


### Bug Fixes

* **adcs:** require the password again when connection settings change ([32d896c](https://github.com/metril/certforge/commit/32d896c24772c728f9c4c879b8fe86cd7e19df37))
* **agent:** negotiate Docker API version for restart hooks ([#80](https://github.com/metril/certforge/issues/80)) ([ebe2ec0](https://github.com/metril/certforge/commit/ebe2ec0e705b56757a67057514b896698344769f))
* **api:** declare the deploycreds:reveal API key scope ([583a61d](https://github.com/metril/certforge/commit/583a61d5e3b000028c50028027f264fff7cabcdc))
* **delivery:** gate host key changes and keep target secrets on credential edits ([88e2335](https://github.com/metril/certforge/commit/88e2335d997a0cf32063771ea5005b8b596e4b49))
* **orgs:** count deploy credentials before deleting an org ([3fd6f47](https://github.com/metril/certforge/commit/3fd6f47817a863ead6c669afbab57bb1be461b9a))
* **web:** gate host key and SSH port changes on credential-backed targets ([f18df15](https://github.com/metril/certforge/commit/f18df1544d9759bf0b372c91f9b72ce3cf012047))

## [0.25.0](https://github.com/metril/certforge/compare/v0.24.0...v0.25.0) (2026-10-12)


### Features

* **agent:** DOCKER_HOST for restart hooks ([8fbd77e](https://github.com/metril/certforge/commit/8fbd77e6e5ed2799680787867a3b1f368fa5e90d))
* **agent:** DOCKER_HOST for restart hooks ([441622d](https://github.com/metril/certforge/commit/441622ddadceadfce03101d9f5e2f9f2dfc3d10e))

## [0.24.0](https://github.com/metril/certforge/compare/v0.23.0...v0.24.0) (2026-10-12)


### Miscellaneous Chores

* release 0.24.0 ([dc0d57a](https://github.com/metril/certforge/commit/dc0d57aeef247b167801a442b46a9758fca5eba7))

## [0.23.0](https://github.com/metril/certforge/compare/v0.22.0...v0.23.0) (2026-10-12)


### Features

* **agent:** report restart targets on heartbeat ([0f649f3](https://github.com/metril/certforge/commit/0f649f312fae6153e60cd4df1ae2c38453d20a9d))
* **agents:** store restart targets from heartbeat and expose on clients ([476ac35](https://github.com/metril/certforge/commit/476ac351d2e3e003db2e4d80d55ef6436bfa7d81))
* **hooks:** pick restart targets from what the agent can restart ([0803dc3](https://github.com/metril/certforge/commit/0803dc3a2a8754b22dc0fbb93c2f43b85121b686))
* **web:** restart target picker and grant allowlist warning ([397e9df](https://github.com/metril/certforge/commit/397e9df9435a119eaf10f04f7a5f94bb0aaa2db6))


### Bug Fixes

* **api:** describe RestartTarget schema ([758d9f8](https://github.com/metril/certforge/commit/758d9f8dbd0e434c758c7deb047b29baadaf308e))
* **web:** keep hook.target help to two sentences ([330a839](https://github.com/metril/certforge/commit/330a839f5f9bc24f48e81b1af3bc8a345e2cc9d4))

## [0.22.0](https://github.com/metril/certforge/compare/v0.21.0...v0.22.0) (2026-10-12)


### Features

* **deploy:** post action for server grants over an ssh target, recorded as hook runs ([7fc01d9](https://github.com/metril/certforge/commit/7fc01d9e3d9f111fcf36d36cbf131033b5ac4b31))
* **deploy:** post actions for server grants over an SSH target, recorded as hook runs ([07fc700](https://github.com/metril/certforge/commit/07fc700e99d9af071a6bbff29ca20012d1281fca))
* **web:** post action on server grants and a hook runs tab on server targets, plus docs ([b789ebc](https://github.com/metril/certforge/commit/b789ebccdbe34527a49ae7168efa982d1ee734f8))


### Bug Fixes

* **api:** post actions require delivery:write ([3d77920](https://github.com/metril/certforge/commit/3d779202859592d32e6a0a08e7789d94095eca53))
* **db:** make hook_runs.deploy_target_id deferrable like other foreign keys ([c5a0312](https://github.com/metril/certforge/commit/c5a0312578ab6f90ba8a75b9e063c70bc13611a1))
* **web:** regenerate API types for hook runs and type the phase lookup ([9dd3d05](https://github.com/metril/certforge/commit/9dd3d0531fbed6e98f328cc1a2649d608a8b458c))

## [0.21.0](https://github.com/metril/certforge/compare/v0.20.0...v0.21.0) (2026-10-12)


### Features

* **agent:** restart hook runner for docker containers and systemd units ([e3e2053](https://github.com/metril/certforge/commit/e3e205365020563e5d61c820f85ea9e07217bd49))
* **hooks:** restart hook kind for Docker containers and systemd units ([51d67a7](https://github.com/metril/certforge/commit/51d67a75f6b2796904c065262c939592b09a8bb7))
* **hooks:** restart hook kind in schema, API and validation ([2cbd169](https://github.com/metril/certforge/commit/2cbd169001f6acd5039c8e1bf599f3ab9c2b964c))
* **web:** restart hook kind in the hook sheet, plus docs ([0e3e4bb](https://github.com/metril/certforge/commit/0e3e4bb2a483689f76c5ce925f320a384b08f023))


### Bug Fixes

* **hooks:** describe HookInput.kind and set kind in test fixtures ([b3875ee](https://github.com/metril/certforge/commit/b3875ee4d9a2f6ab82d4eedc4c50f12645fe949d))
* **hooks:** no redirects on docker client, allow templated systemd units ([a503e4a](https://github.com/metril/certforge/commit/a503e4a81f1d0ca536b351b4c93772806c5aff84))

## [0.20.0](https://github.com/metril/certforge/compare/v0.19.0...v0.20.0) (2026-10-12)


### Features

* **auth:** grant a default org role to first-time OIDC users ([55f6224](https://github.com/metril/certforge/commit/55f62247d30354563d3ec18b4695a19dfa6a8c8d))
* **web:** default org picker, role and domains for OIDC first login; clearer no-organization page ([87b8a69](https://github.com/metril/certforge/commit/87b8a698446f85f1217146f9e60848eff03f3355))


### Bug Fixes

* **auth:** adapt authn integration test to UpsertOIDCUser row ([bec517c](https://github.com/metril/certforge/commit/bec517c5de7f0dedaf81bc00becb9a9e1160616c))
* **auth:** OIDC display name from preferred_username and default org role on first login ([8cd950a](https://github.com/metril/certforge/commit/8cd950a77cdc05d077ec698de55b3a0fae7dd58f))
* **auth:** prefer preferred_username for OIDC display name, add usernameClaim setting ([5bc3551](https://github.com/metril/certforge/commit/5bc3551c8bcb350d08844f53b0cdf1b854de4f10))
* **auth:** require email_verified for the default-role domain filter ([2eba03f](https://github.com/metril/certforge/commit/2eba03fb39cd59b7b5aa76e726d3d9746b905289))

## [0.19.0](https://github.com/metril/certforge/compare/v0.18.0...v0.19.0) (2026-10-11)


### Features

* **deploy:** MikroTik RouterOS 7 deploy target (SCP upload + REST import) ([1a2e487](https://github.com/metril/certforge/commit/1a2e487a69e4d2a3ab0bfd75b98e0a0fbc997452))

## [0.18.0](https://github.com/metril/certforge/compare/v0.17.0...v0.18.0) (2026-10-11)


### Features

* **deploy:** TrueNAS SCALE deploy target (JSON-RPC over WebSocket) ([87b4060](https://github.com/metril/certforge/commit/87b406096dc4349933768143b8cdbf487c7329d3))

## [0.17.0](https://github.com/metril/certforge/compare/v0.16.0...v0.17.0) (2026-10-11)


### Features

* **api:** adcs CA type, AdcsConfig schema and password handling ([82b38e0](https://github.com/metril/certforge/commit/82b38e0c4f1eb0a31eede0d7720d1dacd5b6e6f3))
* **issuance:** adcs CA kind with sealed password, policy-resolved create, non-retryable pending/denied ([7bd849c](https://github.com/metril/certforge/commit/7bd849c08561987890840cf0e5eb59c58621e88f))
* **signer:** CSR extensions and adcs signer (XCEP/WSTEP) ([349ad80](https://github.com/metril/certforge/commit/349ad8049ef7c40bbb6b99c829d6a1381b48a827))
* **web:** AD CS CA kind picker, form, detail and tests ([6a4b91a](https://github.com/metril/certforge/commit/6a4b91a42b53c80bc092d1300fc3c6e139db31e4))


### Bug Fixes

* **issuance:** adcs rejects approval-required templates; drop non-retryable path ([1134a84](https://github.com/metril/certforge/commit/1134a84696695b272e8d3623a234c1d8c75e0919))
* **issuance:** adcs update reads secret_cfg under the row lock ([d52a291](https://github.com/metril/certforge/commit/d52a291bfa7b961c7b69ea78cf021fcae91a852a))

## [0.16.0](https://github.com/metril/certforge/compare/v0.15.0...v0.16.0) (2026-10-11)


### Features

* **deploy:** pfSense Plus deploy target (Netgate built-in REST API) ([d96657e](https://github.com/metril/certforge/commit/d96657e56e064c65a0bbcbb9be839ec86b67b456))

## [0.15.0](https://github.com/metril/certforge/compare/v0.14.0...v0.15.0) (2026-10-11)


### Features

* **deploy:** generic SSH deploy target with PiKVM and GL.iNet Comet presets ([a9f624c](https://github.com/metril/certforge/commit/a9f624ca9d7bf162ff095b1bed154b37ce6d7495))

## [0.14.0](https://github.com/metril/certforge/compare/v0.13.0...v0.14.0) (2026-10-11)


### Features

* **authentik:** register server-only target, docs and help ([f70d3a1](https://github.com/metril/certforge/commit/f70d3a120871c4a506f98c2b354150bfc484e007))
* **deploy:** Authentik certificate-keypair deploy target ([766cd15](https://github.com/metril/certforge/commit/766cd1560ab518968c8eb0c9f0656e7c271a277b))
* **deploy:** authentik certificate-keypair target ([376938c](https://github.com/metril/certforge/commit/376938c5c26349254888603516b34e1f91bdcc87))

## [0.13.0](https://github.com/metril/certforge/compare/v0.12.0...v0.13.0) (2026-10-11)


### Features

* **api:** add authentik, pfsense, truenas, routeros, ssh deploy target types ([639148d](https://github.com/metril/certforge/commit/639148dbf0395fa67968555656f131109d6e296b))
* **httpx:** per-client MaxBody, DialContext and HTTPClient accessors ([b787c3f](https://github.com/metril/certforge/commit/b787c3fed17cafcc7c08001071c8b9fbcfa1b567))
* **targets:** add sshx client with pinned host key and atomic WriteFile ([0f9765f](https://github.com/metril/certforge/commit/0f9765f55dffaf07325891bb9afc280644cccefc))
* **targets:** shared transport for device deploy targets (httpx MaxBody, sshx, WebSocket) ([4be6142](https://github.com/metril/certforge/commit/4be61421282f626addb69b9d7db192a71a17ffa4))
* **targets:** WebSocket dial options sharing httpx policy ([606a43b](https://github.com/metril/certforge/commit/606a43b37d93f41a4b6f843c0bd6388af82d2762))


### Bug Fixes

* **sshx:** host key algorithms, umask, path validation, known_hosts markers ([4d021e2](https://github.com/metril/certforge/commit/4d021e278f8f81987f868465d431b151d4240610))

## [0.12.0](https://github.com/metril/certforge/compare/v0.11.0...v0.12.0) (2026-10-11)


### Features

* **flow:** filters, detail panel, clickable edges and a visual refresh ([3f872a8](https://github.com/metril/certforge/commit/3f872a805f52e228ba05ba7bd892d23cdf184531))

## [0.11.0](https://github.com/metril/certforge/compare/v0.10.0...v0.11.0) (2026-10-11)


### ⚠ BREAKING CHANGES

* **agents:** the traefik target's defaultCert setting moved to the grant's targetOptions (migration 00026 keeps one default per client). Agents must be upgraded with the server: an old agent ignores grantOptions and drops the default certificate on its next deploy; a new agent cannot parse an old server's target config.

### Features

* **agents:** certsDir on a grant needs delivery:write ([f46d51a](https://github.com/metril/certforge/commit/f46d51a2f178af2b40cec9bd1558f05fbaefa96d))
* **agents:** validate grant target options ([7b6c3a3](https://github.com/metril/certforge/commit/7b6c3a3cdf25b40c1eb48a34b935e37abca891e3))
* **api:** grant targetOptions ([2ce0a64](https://github.com/metril/certforge/commit/2ce0a644b883dabe3b91c5eee8902088e3e51ccf))
* **db:** grant target_options column with defaultCert backfill ([f16e302](https://github.com/metril/certforge/commit/f16e3029288269f1025bc090d31cdd547d30501d))
* **delivery:** per-grant traefik options ([aace1c4](https://github.com/metril/certforge/commit/aace1c4c651d7f81768ed0fed396165b7c5cda4e))
* **targets:** grant options interface and agent proto ([eae4b4a](https://github.com/metril/certforge/commit/eae4b4af0ad124d539ca53c723e96a8f19e2dd89))
* **web:** grant target options form ([c74ff35](https://github.com/metril/certforge/commit/c74ff35e83d3eaeef835bd5e46cc0f6b77228105))


### Bug Fixes

* **api:** reject targetOptions on server grants ([6c7936b](https://github.com/metril/certforge/commit/6c7936b4875156e237152cc368936fa3053d6b51))
* **db:** backfill default certificate on one grant per client ([54965d8](https://github.com/metril/certforge/commit/54965d8dc9708f6e4bbc4346bf37c5321626579d))
* **db:** key 00026 default-cert backfill on client, dir and stores ([b7982a2](https://github.com/metril/certforge/commit/b7982a2228d301cf4e85d0c81d9949f0b900680b))
* **db:** treat empty stores as default in 00026 backfill key ([e5a37a9](https://github.com/metril/certforge/commit/e5a37a9c1699cb34b4dd1eefb81fac7050cb7639))
* **web:** grant options dirty state ([6996999](https://github.com/metril/certforge/commit/6996999bc8bf18d8d910bb731cd116cc030e95e7))

## [0.10.0](https://github.com/metril/certforge/compare/v0.9.0...v0.10.0) (2026-10-11)


### Features

* **api:** DELETE /users/{id} with orphaned API key handling ([8328643](https://github.com/metril/certforge/commit/8328643f802653a6464a172200e8e158e8d07e2a))
* **authn:** reject API keys whose creator was deleted ([3c98745](https://github.com/metril/certforge/commit/3c9874525c057f0a0c91c66aa446bf85f94df5b2))
* **db:** allow orphaned API keys and add user delete queries ([5fbbf5a](https://github.com/metril/certforge/commit/5fbbf5ac0bf9b61cbc4a2afefe0950a2c0e0c1f8))
* **db:** migration 00025 for user deletion ([bcbd901](https://github.com/metril/certforge/commit/bcbd9019896f5884160ca602ebebd7070b048699))
* **web:** delete user from the Users tab ([a52de86](https://github.com/metril/certforge/commit/a52de86ecec8639e2c74f67572eb3b21b43551ce))
* **web:** useDeleteUser mutation and deleted-creator key test ([a1953ee](https://github.com/metril/certforge/commit/a1953ee852de1e3035ae0fcd8a6a92c1ffdabe4d))


### Bug Fixes

* **authn:** merge userinfo claims into OIDC login ([d405ecd](https://github.com/metril/certforge/commit/d405ecd29d0522ecc71a09d7e73a790f58594d93))
* **authn:** read OIDC claims from userinfo; feat: delete users ([93f5421](https://github.com/metril/certforge/commit/93f5421dc9e9964920867b06937827e07db074e2))

## [0.9.0](https://github.com/metril/certforge/compare/v0.8.0...v0.9.0) (2026-10-10)


### ⚠ BREAKING CHANGES

* **agent:** carry the WebSocket in a signed upgrade and a sealed channel
* **agent:** enrol with a token proof and administrator approval
* **api:** require signed, sealed requests on every agent route

### Features

* **agentca:** issue a 24h responder signing certificate renewed by Reload ([3ec83d6](https://github.com/metril/certforge/commit/3ec83d692e34fe36c0a422eb092a63ba4c89c48c))
* **agent:** carry the WebSocket in a signed upgrade and a sealed channel ([83fd4bc](https://github.com/metril/certforge/commit/83fd4bcc87192dc3ceb9168dd4ec82dd7eecf093))
* **agent:** choose the TLS roots by transport mode and drop client-certificate TLS ([5b6a02c](https://github.com/metril/certforge/commit/5b6a02ccd9306d837077a92992fb81d021826896))
* **agent:** enrol with a token proof and administrator approval ([5186fa7](https://github.com/metril/certforge/commit/5186fa79e64abf02814d95b8cea98dfc450d35d9))
* **agentproto:** add HPKE, session AEAD and HTTP message signature primitives ([5cc08a7](https://github.com/metril/certforge/commit/5cc08a727daee8e0bd06239eb6a9f2c33839bdb3))
* **agents:** authenticate by client id and serial, verify agent certificates ([603fe98](https://github.com/metril/certforge/commit/603fe98ddd0e604b2f785b8c943dac5c5401df66))
* **agent:** sign and seal REST over an ephemeral-key session ([f579faf](https://github.com/metril/certforge/commit/f579fafac9dc4d8ea760e56cd83807d26d22d32c))
* **api:** require signed, sealed requests on every agent route ([6ac6c5e](https://github.com/metril/certforge/commit/6ac6c5e6dc70521305d8428ad5a7ce2c6c76aac1))
* **web:** approve or reject agent enrolments ([b880e0e](https://github.com/metril/certforge/commit/b880e0e54db8978e41c2fc9daf01025bfed09663))


### Bug Fixes

* **agentproto:** session-owned seq with replay protection, raw r||s signatures, responder EKU ([60c927a](https://github.com/metril/certforge/commit/60c927adacee81b8647c853b52ffcc2cee56f165))
* **agentproto:** sign refusals only after verification and cover Cf-Error ([78e2079](https://github.com/metril/certforge/commit/78e20793f4a23a005bc9d7c616a0ead605975f1f))
* **agent:** rate limit signed REST per client instead of per address; retry 429/503 with backoff ([bbe3ef7](https://github.com/metril/certforge/commit/bbe3ef750b82709d49c61f70dbe4cc6376dca0b7))
* **agent:** retry a busy handshake and a failed reconcile with backoff ([61b774d](https://github.com/metril/certforge/commit/61b774d02aa1306a2c837113f351ce9567cd285c))
* **api:** rate limit and session-check secure agent routes, share one nonce cache, cap it, accept listener-name authorities ([fbbc684](https://github.com/metril/certforge/commit/fbbc68405728e8d8c7b2383d2b086414291449f8))
* **db:** derive enrollment_tokens.lookup_id on insert so pre-upgrade backups restore ([d87c8f7](https://github.com/metril/certforge/commit/d87c8f7e777a0619b1899dc04ba28e7b126845c6))
* keep the approval dialog open across refetches, poll past token expiry, lock the pending cap, scope request lookup by org ([721a8c3](https://github.com/metril/certforge/commit/721a8c3665ab80db09d0ca5d77063b7e91bc0524))
* **web:** name the Clients nav link via aria-label so the badge adds no stray space ([b5704d0](https://github.com/metril/certforge/commit/b5704d0cecb673e43ab8f306d5e125059a101a7b))
* **web:** reword retire CA consequence; reject {#id} anchors in help test ([0e40cf7](https://github.com/metril/certforge/commit/0e40cf77a1a526140d17694b1fc98129c9c61dc6))

## [0.8.0](https://github.com/metril/certforge/compare/v0.7.3...v0.8.0) (2026-10-10)


### Features

* **challenge:** support DNS-over-HTTPS resolvers for propagation checks ([8cf0d78](https://github.com/metril/certforge/commit/8cf0d781099434b913829cc6685de5684065d1bb))
* **issuance:** DNS credential test verifies the TXT record is visible ([b577ab2](https://github.com/metril/certforge/commit/b577ab2cc8b83053793e23d59cf24b1f56a86363))
* **issuance:** hint at DNS interception and negative caching on propagation failure ([c803a59](https://github.com/metril/certforge/commit/c803a594c1c86c0dbf49d849e2850527ed1b20f5))


### Bug Fixes

* **challenge:** refuse DoH redirects and treat failure rcodes as errors ([cc042b7](https://github.com/metril/certforge/commit/cc042b7d63277d837678269af9a43ddc8946291f))
* **challenge:** wait 20s before querying configured resolvers ([c531af7](https://github.com/metril/certforge/commit/c531af7e32a7f386690917d124965d2258cbccf4))
* DNS-01 propagation checks behind DNS-intercepting networks ([8b07451](https://github.com/metril/certforge/commit/8b07451831e08b79f46727ee0ee5c4da1571a932))
* shorten resolver help copy and satisfy lint ([4b97209](https://github.com/metril/certforge/commit/4b9720971cfd5d1f6d3fb65202e6bbe9dbb7e645))

## [0.7.3](https://github.com/metril/certforge/compare/v0.7.2...v0.7.3) (2026-10-09)


### Bug Fixes

* **challenge:** validate host-composing credential fields for f5xc ([3757222](https://github.com/metril/certforge/commit/3757222f9bf96329a40d07d3089cd0c45b55548a))
* **issuance:** re-check revoked key inside the success transaction ([b85f803](https://github.com/metril/certforge/commit/b85f803120424cdd943fe0fd1b7c89018c818db5))
* review round 5 (backup compatibility, sweep and revoke races, f5xc host, web tooltips) ([eb07b83](https://github.com/metril/certforge/commit/eb07b836d255fe5f199f981d34665077b7a90527))
* **web:** saved views clear the list's other filters on apply ([42f7495](https://github.com/metril/certforge/commit/42f7495ad38269080b1aea04509470a2f70ceac6))
* **web:** tooltips on icon-only close and remove buttons ([8f7c170](https://github.com/metril/certforge/commit/8f7c170c819b23498ea9e4fd7cc51f3afa8634a5))

## [0.7.2](https://github.com/metril/certforge/compare/v0.7.1...v0.7.2) (2026-10-09)


### Bug Fixes

* **db:** use an SQL comment in StaleServerDeployments so sqlc generates it ([21c7f05](https://github.com/metril/certforge/commit/21c7f056c060cac31da36fab0177331c67e56be0))
* **deploy,issuance:** sweep failed rows every 6h; revoked-key check outside the tx ([9383729](https://github.com/metril/certforge/commit/93837295d850e1b40fed40a7dea0cdd2bde0f87c))
* **deploy:** confine vault-kv mount to a single segment for non-global writers ([96e5d9f](https://github.com/metril/certforge/commit/96e5d9fb76162b331d84b0d1a6f47681d46ef9ec))
* review round 4 (deploy sweep, revoked key, vault-kv mount, web) ([e892fcd](https://github.com/metril/certforge/commit/e892fcdfc70f1a5e1fd21b846328d4da921d727a))
* **web:** keep disabled IconButton one stable aria-disabled element ([570da76](https://github.com/metril/certforge/commit/570da76af4c7e8e9c0cffcea992b8e444cad7b6e))
* **web:** let optional schema pickers be cleared ([a215aae](https://github.com/metril/certforge/commit/a215aaeade709501d12dbf1d7c0f2e6c7ceefde0))
* **web:** make Combobox non-clearable by default, opt in for optional pickers ([9ed696a](https://github.com/metril/certforge/commit/9ed696aa28d7ee5ee579578b65a654d6cb8c9e93))
* **web:** refresh certificate and attempts after revoking a version ([bc7f188](https://github.com/metril/certforge/commit/bc7f188b6de1f11ac0e7c789f62faf4ab0fa379b))

## [0.7.1](https://github.com/metril/certforge/compare/v0.7.0...v0.7.1) (2026-10-09)


### Bug Fixes

* **agents:** read CA and material through the open transaction and bound OnVersion ([c851946](https://github.com/metril/certforge/commit/c85194696386b6cc77ac24fe6dd3cd8160a3e0cf))
* **api:** require keys:export to re-enrol a client holding key-bearing grants ([4dd3f88](https://github.com/metril/certforge/commit/4dd3f8878ee46247db2ad48ae389d944c348a20a))
* **backup:** include ca_crls in the backup manifest ([8d5295d](https://github.com/metril/certforge/commit/8d5295d1ed35c27c21d0579e05ac15fb42e0a1f3))
* **challenge:** keep legacy rfc2136 and oraclecloud field names after lego bump ([adcb741](https://github.com/metril/certforge/commit/adcb74198c4b77704f052dd8494bcafd11331bf6))
* **crl:** persist signed CRLs and re-sign only on revocation or near expiry ([e984191](https://github.com/metril/certforge/commit/e98419112c96cfcf006bb82463f71719ea914d7a))
* **crl:** take a fresh crl_number for every signed CRL ([806ac8c](https://github.com/metril/certforge/commit/806ac8cac2c74d27c3f6a874b7bac6a1a297d6ff))
* **db:** make ca_crls foreign key deferrable ([3f785bd](https://github.com/metril/certforge/commit/3f785bd9e6502b58a4121b425f5748088ff954a5))
* **deploy:** per-row deploy_seq so a re-armed server deployment is not dropped or overwritten by a stale job ([866e724](https://github.com/metril/certforge/commit/866e724f4939d10b068f26e11dc35217991d206d))
* **dnscreds:** allow only AZURE_AUTH_METHOD=env for non-admins and force it on build ([159a460](https://github.com/metril/certforge/commit/159a4604a78a3ef1cc01a5d2f3bb00502da7b2ca))
* **dnscreds:** restrict ambient cloud identity to global settings:write ([ab17286](https://github.com/metril/certforge/commit/ab1728621f022a374c38611a208db759c1a2779e))
* **issuance:** never reuse a private key shared with a revoked version ([44d3c89](https://github.com/metril/certforge/commit/44d3c89f1b1589741aded26455e5c63776af4350))
* **issuance:** record vault revocation and renewal trigger atomically ([0e2959b](https://github.com/metril/certforge/commit/0e2959bf5e709048fdab39e49b27f048df59337e))
* **issuance:** renew a managed certificate immediately when its current version is revoked ([dcb9e6d](https://github.com/metril/certforge/commit/dcb9e6dfe01878440179f482ce6bc4cfbce433cf))
* **monitor:** scale expiring threshold to short-lived leaf lifetime ([3e83e6c](https://github.com/metril/certforge/commit/3e83e6c96d1fa28ccf1ca09bd99bbc623151af30))
* **notify:** record a delivery as failed when its send never runs on the final attempt ([b5b9f8c](https://github.com/metril/certforge/commit/b5b9f8ce7d2061b5ff8be017723f739d68a13902))
* review round 3 (Go, security, certificates, web) ([a829cbe](https://github.com/metril/certforge/commit/a829cbe938136f242d223cfd5a740727550360d6))
* **web:** add IconButton so every icon-only button has a tooltip ([d6e2e51](https://github.com/metril/certforge/commit/d6e2e511394d512d13b08de60c6a78c502748ae2))
* **web:** Enter on a DataTable row falls back to onRowClick ([492e82c](https://github.com/metril/certforge/commit/492e82ca066d1aef90b8e370ab1322d69e572657))
* **web:** keep download sheet open after a generated-password export ([e3ea881](https://github.com/metril/certforge/commit/e3ea8812d09df1dffb40ed1a521761af9e4232ae))
* **web:** single tooltip for disabled row Delete; clear download notice on password change ([177bb8a](https://github.com/metril/certforge/commit/177bb8a484ec5666e1b2ec55092015cbfb27dbaa))

## [0.7.0](https://github.com/metril/certforge/compare/v0.6.0...v0.7.0) (2026-10-04)


### Features

* **api:** certificate overview summary endpoints per org and across orgs ([52c76d0](https://github.com/metril/certforge/commit/52c76d037b4fbbb0e53c3baa941301611f6b522e))
* **audit:** HMAC-signed head anchor detects tail truncation ([e7ecda5](https://github.com/metril/certforge/commit/e7ecda53e5ea9d3d581efab350926d8239f4edb5))
* **auth:** optional setup token, API key maximum lifetime and per-user cap, clear response when setup commits but sign-in fails ([869d6ff](https://github.com/metril/certforge/commit/869d6fff1dc415547ff27927a839542078919c09))
* **backup:** audit a failed on-demand backup ([236c9ae](https://github.com/metril/certforge/commit/236c9ae41f393d1adb25f7845ccf0aaea4a50600))
* **cfctl:** warn on stderr when the bearer token would go over cleartext http ([b00b7c4](https://github.com/metril/certforge/commit/b00b7c46ab13cedc42c26d952fc60c0669494cc8))
* **db:** prune old issuance attempts and hook runs, with supporting indexes ([ca680e6](https://github.com/metril/certforge/commit/ca680e64ef0d9c414f41900f47622bf8fb801b72))
* **monitor:** go unreachable only after two consecutive failed checks ([80c9cde](https://github.com/metril/certforge/commit/80c9cde901922503022dcec012556bed9cbe1268))
* **notify:** retry deliveries with capped exponential backoff over about five hours ([74e789e](https://github.com/metril/certforge/commit/74e789e53300885261b72a32d86faeb62860c1a5))
* **notify:** signed timestamp and V2 webhook signature alongside the existing one ([cdbae80](https://github.com/metril/certforge/commit/cdbae8088ce28671f4898e22c2c449ceaa0693de))
* **sites:** show how many clients a site delete detaches ([196d40e](https://github.com/metril/certforge/commit/196d40e960cd7b410679cc026b0e9f6f35c6eadd))
* **web:** default the audit range to 30 days while searching; keep a populated list on a failed refresh ([0d58b99](https://github.com/metril/certforge/commit/0d58b99a560af1585392447cb25b01f3977133a8))
* **web:** setup token field in the wizard and API key policy in the create sheet ([d16105a](https://github.com/metril/certforge/commit/d16105a13ad681605915c480d586645d9c268f2e))


### Bug Fixes

* **acme:** clamp Retry-After to 24h and guard duration overflow ([03cbe06](https://github.com/metril/certforge/commit/03cbe064eece9d61342195b29330d7327f921c17))
* **acme:** report a cancelled context when the CA reply races the cancellation ([c05d1b4](https://github.com/metril/certforge/commit/c05d1b45b24f1cfdcfea91eeb63852b26743e930))
* **acme:** wrap the underlying error alongside the cancellation ([da57f5d](https://github.com/metril/certforge/commit/da57f5dedb65cd3e9a26f7387587de2083a81748))
* **agent:** answer ACME challenges while a reconcile is running ([5cee4d4](https://github.com/metril/certforge/commit/5cee4d460495ea26a487624394aae1f1f3995edc))
* **agent:** create new parent directories 0755 again, keep the stale temp sweep ([966636f](https://github.com/metril/certforge/commit/966636f7a7aa2a4a2ee29b11ceb95535054fe2a9))
* **agent:** guard agent state shared between heartbeats, renewals and reconciles ([b81b1c2](https://github.com/metril/certforge/commit/b81b1c222407f5039e11fb25c9b4bc3d018fc950))
* **agenthub:** bound each OnMessage call well under the idle timeout ([7e0d59c](https://github.com/metril/certforge/commit/7e0d59c448105a1a0a079f56e710fa7403258798))
* **agent:** install a grant's files all-or-nothing and tolerate hooks without a command ([7282970](https://github.com/metril/certforge/commit/7282970a8e9510b9036570fc02d3e9b805a3a11a))
* **agent:** let an in-flight reconcile finish when the session drops ([f93b1d8](https://github.com/metril/certforge/commit/f93b1d86757e267b8724ecd00a58866badbf9f75))
* **agent:** private parent dirs for secret files and sweep stale temp siblings ([cfa805a](https://github.com/metril/certforge/commit/cfa805a01214c6268b14b798849aeb101dde4875))
* **agent:** raise the agent websocket read limit to 8 MiB ([8eb536c](https://github.com/metril/certforge/commit/8eb536c96eef83a1cb5647ce31d406de7f0e352b))
* **agent:** reject a non-https agent URL at enrolment and identity load ([dd2becf](https://github.com/metril/certforge/commit/dd2becf0bf6d18bd7b0f60f92d9f0a138ce3ff60))
* **agents:** a failed settings reload serves the stale value for a full TTL ([964250c](https://github.com/metril/certforge/commit/964250c4c630dd8e183c40614008fa5660d6dfd9))
* **agents:** consume the enrolment token before loading CA material ([ff67fc9](https://github.com/metril/certforge/commit/ff67fc9b492042048d9dd8cfa04907a3c5ad7d8f))
* **api:** apply the SSRF URL policy to DNS credential URL fields ([8019c94](https://github.com/metril/certforge/commit/8019c94c3a7b770cb9188c208ac9d59b53a9aa8d))
* **api:** apply the URL policy to an ACME CA directoryUrl ([94df9fc](https://github.com/metril/certforge/commit/94df9fcf8bc6a08200142f4966f9a05804f64ba3))
* **api:** block org delete on channels and monitors; audit and warn about clients detached by a site delete ([99a6f44](https://github.com/metril/certforge/commit/99a6f44e4658745ae4d6a0b76efe62220549b7f6))
* **api:** cache the readyz database ping and KEK canary for a few seconds ([c059205](https://github.com/metril/certforge/commit/c0592056ba2abe9f41476b16e30a4a6a459a8054))
* **api:** cap agent REST bodies at agentproto.MaxMessage ([db4eb24](https://github.com/metril/certforge/commit/db4eb24c27a8ff9f74bce9a0cc1f38f81ad0b3d3))
* **api:** check the CRL issuer serial before unsealing and bound the CRL cache ([195b7e8](https://github.com/metril/certforge/commit/195b7e8d17390904f6997bff6decf382a0ce14e7))
* **api:** document 400 on the attempts list now that it takes a query parameter ([98a3ce8](https://github.com/metril/certforge/commit/98a3ce88975b4d70ddfda4cf7e1658bb346f93d6))
* **api:** extend the import read deadline only after authentication and authorization ([6393b1a](https://github.com/metril/certforge/commit/6393b1a054939b7f4465b82bfdfff72215a9d100))
* **api:** extend the read deadline for the certificate import upload ([2f54141](https://github.com/metril/certforge/commit/2f54141bd4239625728cf78017c2b8d283c53898))
* **api:** fixed detail for an unrecorded vault revocation, no database text ([d1cc9fd](https://github.com/metril/certforge/commit/d1cc9fdb077e9eb479d76e6a8d0ee64ac82060b4))
* **api:** grandfather a vault-kv target's path only while its mount is unchanged too ([8363046](https://github.com/metril/certforge/commit/83630462e983a93e8b6ee637a83fc0a360241f73))
* **api:** hide the Vault settings address from principals without settings write ([e058ecd](https://github.com/metril/certforge/commit/e058ecddd40b053abf4a5a71c73e5e219ef3c1dd))
* **api:** leave imported off a failed import preview ([12e1a4f](https://github.com/metril/certforge/commit/12e1a4ff4b32557501b9a6201707ac9f22a78298))
* **api:** make the overview needs_look flag NULL-safe and sort urgent rows before manual-DNS extras ([727a4d5](https://github.com/metril/certforge/commit/727a4d5722340d7d9e2408f07f4ef2cc00aa7559))
* **api:** raise the agent websocket read limit to 8 MiB ([ebaa7a7](https://github.com/metril/certforge/commit/ebaa7a77dbd74229298db5b0f9742ff2969460aa))
* **api:** refuse deleting a certificate that a monitor expects, and show the reason in the bulk delete toast ([77a97da](https://github.com/metril/certforge/commit/77a97da8b1a61261397af564871d72032d64687e))
* **api:** report the certificates created before an import failed ([540c54e](https://github.com/metril/certforge/commit/540c54e87fe559d5df9725d50a71fca02bd6f045))
* **api:** require keys:export for agent grants that deliver a private key ([26e9f31](https://github.com/metril/certforge/commit/26e9f31f82fbf1d66d067f44701ac1afde4486df))
* **api:** require keys:export to make an in-use layout key-bearing ([2ff38d1](https://github.com/metril/certforge/commit/2ff38d1f651248ea64a97a28ac447e253e5d6ef2))
* **api:** return the signer's safe detail in the CA 502 and log the wrapped error ([7c06dc7](https://github.com/metril/certforge/commit/7c06dc7f3ef6f45e137bdc8c1aa1e9aaba043074))
* **api:** show the Vault address in key status only to settings writers ([410f2aa](https://github.com/metril/certforge/commit/410f2aad05d3d2bc74163677ac2fdf1029db8a9b))
* **api:** withhold other users' OIDC details from callers without global users:read ([1146299](https://github.com/metril/certforge/commit/1146299f67aa14b500dcf51607c0bd739cd463bc))
* **audit:** bind the anchor bootstrap to the chain with an anchor_initialized event ([45514a0](https://github.com/metril/certforge/commit/45514a0b253fe7a3dec847cab047ef76e7e3e589))
* **auth:** audit only the first rate-limited hit per client per window; rate-limit OIDC start and setup ([dac3791](https://github.com/metril/certforge/commit/dac3791335b2b5017585f3ce1fec0cab47fdcb35))
* **auth:** cap argon2 parameters read from a stored hash and rehash on login when they differ ([442d7f3](https://github.com/metril/certforge/commit/442d7f314c24946a818b8c05f474166c863a3f4f))
* **authn:** require https for OIDC issuers outside loopback ([b657dc4](https://github.com/metril/certforge/commit/b657dc423396d3aedaea1b8afa3041b1eb5a356a))
* **auth:** password rehash on login is a compare-and-swap so it cannot undo a concurrent reset ([8adb2d4](https://github.com/metril/certforge/commit/8adb2d439f8799fcd80243b7acd08e9865ef9390))
* **backup:** fsync scheduled archives and their directory, and prune orphaned tmp files ([495df11](https://github.com/metril/certforge/commit/495df11a21faca08fe51457bae5c2962b7b55382))
* **backup:** keep a corrupt chunk during a table load reported as tampering ([ae17411](https://github.com/metril/certforge/commit/ae17411d6df990991ef4cbb6407a17cac8997372))
* **backup:** report a restore into a populated database as an audit conflict, not tampering ([c95e6fd](https://github.com/metril/certforge/commit/c95e6fd6f270b0d03dc35f3d26d5a94c9598ee8a))
* **backup:** spool each table to a private temp file instead of buffering it in memory ([c01e0b3](https://github.com/metril/certforge/commit/c01e0b3bffee45bcebe30057e27ad20677240cd3))
* **backup:** spool in the OS temp dir by default with CF_BACKUP_SPOOL_DIR, memory fallback and a lock that protects live spools from the sweep ([43f24c6](https://github.com/metril/certforge/commit/43f24c64861cb0a80cb142bf6e76a5b7fbcb1ea3))
* **backup:** write the backup file via CreateTemp and fsync file and directory ([4ee1ed1](https://github.com/metril/certforge/commit/4ee1ed15a817a35d26988747382b4459e469afed))
* **cfctl:** guard the 202 JSON bodies against a non-JSON response ([58086fe](https://github.com/metril/certforge/commit/58086fe25e6f4fa01b2bb94b1bb08c440e56c351))
* **cfctl:** report a non-JSON success response instead of dereferencing nil ([b72658b](https://github.com/metril/certforge/commit/b72658b32df3c1ca8788153ff2214f01b524c775))
* **challenge:** check host and address credential fields against the SSRF policy ([51e2c69](https://github.com/metril/certforge/commit/51e2c69c3576e1bc58bae1d174eed3fb6fca331e))
* **challenge:** drop stored credential keys a provider schema update retired ([468d82a](https://github.com/metril/certforge/commit/468d82af6b3083a4023d467d86b197e7e6b9eb69))
* **challenge:** EDNS0 and TCP retry on truncated TXT propagation answers; alias keys keep stored secrets on update ([2e69d77](https://github.com/metril/certforge/commit/2e69d779553499c0177fc6e9d16b50ed78064eae))
* **challenge:** report a failed step after releasing the router lock ([c7bd65c](https://github.com/metril/certforge/commit/c7bd65c71a3025ff6ef70293178bf65d04e13637))
* **challenge:** resolve credential hostnames and refuse blocked or metadata targets ([f52b1bb](https://github.com/metril/certforge/commit/f52b1bbae8d039516d1ec1aaa0031c77dff4562d))
* **config:** reject credentials, query and fragment in the base URL; read CF_SETUP_TOKEN[_FILE] ([fb73f82](https://github.com/metril/certforge/commit/fb73f820c995e97204ca4c8af755da09d44a021d))
* **delivery:** redeploy server grants when their deploy target is edited ([c733b3a](https://github.com/metril/certforge/commit/c733b3acfe4a2630da63f711d32897eae5c30d78))
* **deploy:** lock vault-kv targets in the rename check, certificate before target everywhere ([b5e78f2](https://github.com/metril/certforge/commit/b5e78f23f8fd1e0215177458a55bc1789ab3a4bd))
* **deploy:** publish e2e service ports on loopback only ([b526957](https://github.com/metril/certforge/commit/b526957317f239678196ab2f0a2eee19a73db50e))
* **deploy:** refuse colliding vault-kv server grant paths and confine org targets to their own prefix ([ed6fa30](https://github.com/metril/certforge/commit/ed6fa30b08d2b671b09b6609f772fda7fa0ded50))
* **deploy:** reject duplicate vault-kv key names and layout file collisions ([b792a78](https://github.com/metril/certforge/commit/b792a78628a46542def2aff9e7bd3f58ead01dca))
* **deploy:** require the org prefix as literal text at the start of a vault-kv path template ([5b11dc4](https://github.com/metril/certforge/commit/5b11dc4a2655658e280e53a01c069d420558f221))
* **httpx:** honour Retry-After on 429 and unwrap NAT64/6to4 addresses before classifying ([e4c35c6](https://github.com/metril/certforge/commit/e4c35c67033a5020c23bbb8ac0a842b95d4e81e3))
* **httpx:** return the 429 error when Retry-After outlasts the deadline ([2851a5f](https://github.com/metril/certforge/commit/2851a5f1a630902b8c15298873b861d914a88c5d))
* **importer:** count all inflated tar.gz bytes against the cap ([02c0a8d](https://github.com/metril/certforge/commit/02c0a8d6b0e640f9453980a8ac85567cd7ab736f))
* **importer:** keep foo_ecc beside foo and detect layouts a few directories deep ([0a113c9](https://github.com/metril/certforge/commit/0a113c9f67bcf8c215b5372b893baf63285d236c))
* **issuance:** atomic rate ledger reservation under a per-CA advisory lock ([0576ca2](https://github.com/metril/certforge/commit/0576ca203b7cbb5de05a30498ba53be01eb0bf26))
* **issuance:** audit certificates already imported when a later entry fails ([da0f4ca](https://github.com/metril/certforge/commit/da0f4ca6cccff7a05385e6cac169e3b23f6bb1a7))
* **issuance:** climb the CAA lookup to the TLD per RFC 8659 ([9e9a548](https://github.com/metril/certforge/commit/9e9a548a9abfb6e246002db1161059d59085c986))
* **issuance:** drop expired leaves from the CRL and prune them on revoke ([d9285cf](https://github.com/metril/certforge/commit/d9285cf39dc3dac8cf114d20224536b1417b396e))
* **issuance:** grandfather mustStaple only when the effective CA is unchanged ([ee31c0e](https://github.com/metril/certforge/commit/ee31c0ee726cc3ec830f54aa6afa8db7e602d993))
* **issuance:** grandfather unchanged over-cap rule and resolver lists on update ([3b9721d](https://github.com/metril/certforge/commit/3b9721d57d899c36e7a47bc7729eb3333ee163dd))
* **issuance:** hide and prune expired manual DNS pending records ([0e6a210](https://github.com/metril/certforge/commit/0e6a210f623f83392fa64c8184201da0a586cecb))
* **issuance:** keep an expired certificate expired when a renewal fails ([6a2c4bd](https://github.com/metril/certforge/commit/6a2c4bd064e841fde475d161d53e84a1e1e07ee0))
* **issuance:** keep an issuance counted when storing it fails ([468cf30](https://github.com/metril/certforge/commit/468cf303ef0a0ec42e9bf32780c3fac53b58eb1f))
* **issuance:** keep enqueueing due certificates when housekeeping fails ([6c0daea](https://github.com/metril/certforge/commit/6c0daea98f8f959abfe2bb740a91c55201c234d7))
* **issuance:** keep housekeeping from ever stopping renewals ([24ff570](https://github.com/metril/certforge/commit/24ff5706e6f626effd29b3116322fe6a2730f5ce))
* **issuance:** lock a vault PKI CA's mount and role while it is in use ([ae3c0ea](https://github.com/metril/certforge/commit/ae3c0eae2cb7f830be65038721351ffccf747bd6))
* **issuance:** record a vault revocation on a detached, bounded context ([7cd66a8](https://github.com/metril/certforge/commit/7cd66a816605d7c92b53589cea0c70ad9fc6b5ca))
* **issuance:** refuse a duplicate ACME account email before registering at the CA ([10d4607](https://github.com/metril/certforge/commit/10d4607176a3c909f6d8842cb6e17dd080e02bd1))
* **issuance:** refuse a not-yet-valid or older uploaded version unless allowOlder ([0f30ea4](https://github.com/metril/certforge/commit/0f30ea43a698d366e7bc299ea89c5b03cad82a8c))
* **issuance:** refuse deleting a private CA that has live issued versions ([d8290ae](https://github.com/metril/certforge/commit/d8290aee3ed128daf1d884b33341893dae6eed13))
* **issuance:** refuse mustStaple with a private CA and document the B2, B16 and B18 rules ([3653d11](https://github.com/metril/certforge/commit/3653d11998d0048c79e94b3637fdb8d769a44cf4))
* **issuance:** revoke a vaultpki version without holding locks across the Vault call ([df10d26](https://github.com/metril/certforge/commit/df10d261e4e51ff79b5806dc321200655789a0fa))
* **issuance:** validate per-rule resolvers and cap rules at 50 and resolvers at 10 on write ([d336f21](https://github.com/metril/certforge/commit/d336f21a1d49bf05e90d12d142a608bd391bf456))
* **issuance:** validate the name of an uploaded certificate like a created one ([9794909](https://github.com/metril/certforge/commit/979490935652b0d2ce77598c22dc7518b529cf74))
* **jobs:** give long-running workers explicit timeouts instead of river's 1-minute default ([7b4c74f](https://github.com/metril/certforge/commit/7b4c74fd0b330116d04a57c46ce98726e675077b))
* **localca:** allow a self-signed certificate only at the top of an imported bundle ([669206d](https://github.com/metril/certforge/commit/669206de2ee5faacaf770ab8fbcc29e34ebf0b71))
* **localca:** refuse to issue under an expired or nearly expired issuing certificate ([81c765b](https://github.com/metril/certforge/commit/81c765b27b216ebf14d7b0352a9513e77b5b4c51))
* **localca:** verify imported chains, floor key and signature strength, reject expired roots, unique issuing CN, accept EC PARAMETERS keys ([a5e2948](https://github.com/metril/certforge/commit/a5e2948b34775854a082a435f75da96ba29953c4))
* **metrics:** log a failed refresh and serve the last snapshot until the cache TTL passes ([27b23ba](https://github.com/metril/certforge/commit/27b23ba1b238e39160ba03682f039bccedbb111a))
* **monitor:** a queued check for a deleted or disabled monitor is dropped, not retried ([be2a881](https://github.com/metril/certforge/commit/be2a8811aac8b73b8f5d06be5a3da625c1456d2a))
* **monitor:** compare the failure counter in the transition compare-and-set ([4caf2bb](https://github.com/metril/certforge/commit/4caf2bbe7ff1b8210f68786cbd86598a699f9c87))
* **monitor:** emit the event in the same transaction as the state transition ([e2e8d85](https://github.com/metril/certforge/commit/e2e8d858a663799d19b1b4deca12de208bafadd5))
* **monitor:** enforce the per-org cap under a row lock so concurrent creates cannot exceed it ([e9e4891](https://github.com/metril/certforge/commit/e9e4891521624441e6e0e5420efe26e4a327ce82))
* **monitor:** guard the per-org cap with an advisory lock instead of locking the org row ([c53b782](https://github.com/metril/certforge/commit/c53b782a34dc8ead01f7b34122f4e7a8266b519c))
* **monitor:** reset the failure counter when a monitor is enabled or disabled ([2d2235e](https://github.com/metril/certforge/commit/2d2235e9ce85c58dd5892304ce3b1b276509ae2d))
* **monitor:** say expired for an expired leaf in the event summary and the state chip ([da1e53d](https://github.com/metril/certforge/commit/da1e53dae8f56d0aeb4ba18190adca350a194e94))
* **notify:** a failing SMTP QUIT after accepted delivery is logged, not a send failure ([08dc795](https://github.com/metril/certforge/commit/08dc79518dbe591476858c57adf150e9b77e7b34))
* **notify:** allowlist the detail keys monitor events actually carry ([f5c4a3f](https://github.com/metril/certforge/commit/f5c4a3f594486ea008d22bd765c94e897de6c47c))
* **notify:** do not keep outbound connections alive for per-send clients ([2348024](https://github.com/metril/certforge/commit/2348024a9492ff37a45b84ee0678e5b6bd389051))
* **notify:** skip already delivered deliveries and retry the delivered mark, not the send ([b3a8b8f](https://github.com/metril/certforge/commit/b3a8b8f54ff6d30a747c8ff0151eb62c160806d8))
* **oidc:** single-flight discovery with a brief failure cache; dotted groups claim path ([9e877f3](https://github.com/metril/certforge/commit/9e877f333101997fac1ee314bf727a5436635886))
* **render:** keep JKS trust aliases from overwriting the key entry ([04918e2](https://github.com/metril/certforge/commit/04918e2868f64d58f6b0fb8874bcfb88ed60a2a6))
* second review pass, hardening, performance and Go 1.25 ([f1be399](https://github.com/metril/certforge/commit/f1be399cb42136fa643467b52ee558f3dafab205))
* **security:** zero the reused key bytes after the ACME parse and the backup restore keys after use ([fefcdc0](https://github.com/metril/certforge/commit/fefcdc014d8ba007d1733a7a741e0769322de639))
* **settings:** lock the section row for a PUT so the audit before and secret merge see one state ([3aa0383](https://github.com/metril/certforge/commit/3aa0383a9994e596a1bfecfa2fea4491cfab3ee4))
* **settings:** probe the backup directory with a unique temp file instead of a fixed name ([c8ab5fd](https://github.com/metril/certforge/commit/c8ab5fd11f0a038e65ad47ee12191b4d0b8f8ffe))
* **vault:** log renewal-loop login and renew failures at warn level ([df7a321](https://github.com/metril/certforge/commit/df7a32120891c7607174408ce93d6b36bccbc5dd))
* **vault:** refuse cross-host redirects ([b3197a3](https://github.com/metril/certforge/commit/b3197a3e535da9e2a0a9d4252082d39fc7150935))
* **vault:** validate the PKI role and escape every request path segment ([10a55e7](https://github.com/metril/certforge/commit/10a55e75747cdc4d1495f94ba293e6dbc77879a6))
* **web:** accept trailing-dot hosts and zoned IPv6 in resolvers ([b2095f4](https://github.com/metril/certforge/commit/b2095f4b6cdbc6da20ef1384248d90346fbc43d7))
* **web:** accept underscores in DNS labels; correct IP name help wording ([433f8d7](https://github.com/metril/certforge/commit/433f8d7731ade38e0504d8906405cf4f29c53f2f))
* **web:** anchor the audit search default range to the chosen end date ([c302b93](https://github.com/metril/certforge/commit/c302b9349c5ec62cd69162ee9620bdd76827c858))
* **web:** block a second submit while a certificate wizard, upload or site rename is in flight ([6f0281a](https://github.com/metril/certforge/commit/6f0281a6933a16cfc7a717af908e33b8c1668eaf))
* **web:** block navigation while a new API key is unacknowledged ([387f29e](https://github.com/metril/certforge/commit/387f29e8025293053711245e8f4e532d9fda7411))
* **web:** cap the rendered lines of the attempt log ([f0d6dcb](https://github.com/metril/certforge/commit/f0d6dcbb0b4a0ec43a206ba525b09726d26628a4))
* **web:** compare the settled config for CA sheet dirtiness ([477c14d](https://github.com/metril/certforge/commit/477c14d3384f12edfd498a5eeeaa120930232ac2))
* **web:** drop on a chosen file, stretched-link cards, stale test result, tab filters, defaults invalidation, e2e CSP binding and forbidOnly ([f08a843](https://github.com/metril/certforge/commit/f08a8433e498d416047f8480e759b6e73f90141b))
* **web:** drop settings save variables from the mutation cache ([fd8f7c3](https://github.com/metril/certforge/commit/fd8f7c3743b00db26c25e2f7d3ccc00ad7c94fec))
* **web:** drop the saved settings body from the mutation state after a save ([7e9cbcb](https://github.com/metril/certforge/commit/7e9cbcb4aee2410f33fdfc7a949b3b64318bd010))
* **web:** drop unknown event kinds from the URL filter instead of the whole array ([9ac95a5](https://github.com/metril/certforge/commit/9ac95a5b988868354999f2bf943e7dd3d62ef8e3))
* **web:** Escape on a flow node clears the path even when its tooltip handled the key ([3f793e1](https://github.com/metril/certforge/commit/3f793e1415885958a90cf619881f571783d80e86))
* **web:** explain the disabled Save on a removed grant ([f7e9255](https://github.com/metril/certforge/commit/f7e9255bd8567f3a618f6632c94a7496bd7fcba8))
* **web:** explain why the alert sheets are read-only with a notice and hints ([0d83489](https://github.com/metril/certforge/commit/0d8348962dced20794bbef222a836914ee2d2055))
* **web:** flow connectors skip no-op updates; Escape in inputs and popovers keeps the path ([4dd6990](https://github.com/metril/certforge/commit/4dd699072fefd8648b2d2b15a33169f528a7ffa0))
* **web:** focusable table rows for onRowOpen, aria-current instead of aria-selected ([7995c6a](https://github.com/metril/certforge/commit/7995c6a693c5fa0ddb42b521c478f2ffa6b4b87c))
* **web:** HelpTip opens a focusable popover for Learn more and labels itself ([15ca90e](https://github.com/metril/certforge/commit/15ca90e7a08b4fe8397b8743e20b79e49f0881c8))
* **web:** issuance defaults warn on reload only while a draft is unsaved ([b945a66](https://github.com/metril/certforge/commit/b945a6680693f147164eb02e7ec22898e934e887))
* **web:** keep chip and next-check tooltips hoverable above the card's stretched title ([1d8116a](https://github.com/metril/certforge/commit/1d8116a10da3158f32c130ca41a054976a7f8765))
* **web:** keep populated access, activity and attempt lists on a failed refresh; share the url text hook ([28a028b](https://github.com/metril/certforge/commit/28a028b90805f8dee6ae53651e14c5051c8c6a4a))
* **web:** keep populated channel and monitor lists on a failed refetch ([94bbccd](https://github.com/metril/certforge/commit/94bbccd5af81c0b3e6cb0973dd9422f639dcbc95))
* **web:** keep the grant sheet open with a removed notice when the grant disappears ([1f71a8a](https://github.com/metril/certforge/commit/1f71a8ae2fead4bd5a604e016cacd56353352d02))
* **web:** let a stored secret with minLength be removed ([92b0fb7](https://github.com/metril/certforge/commit/92b0fb71b70c0bfadf1e7073397cada552bb7d00))
* **web:** let issuance number fields be cleared and range-check them inline ([dfdd6b2](https://github.com/metril/certforge/commit/dfdd6b2f301a45db61258ef164d88a53e73b95e2))
* **web:** list every server audit action and resource type ([8b1dc76](https://github.com/metril/certforge/commit/8b1dc76e9901953705c1c35bd9c90cfc0dc52bed))
* **web:** make alert sheets read-only without write access, keep port text while typing, reject duplicate headers ([2417df0](https://github.com/metril/certforge/commit/2417df00a4a91d90d962cd572131b74b6e3ace6c))
* **web:** make issuance defaults read-only without write access, guard every scope change, and block Save on invalid numbers ([0f32625](https://github.com/metril/certforge/commit/0f3262549cd17576115057ad2be697f1249ac7d4))
* **web:** match the whole word name when mapping CA errors to the Name field ([731f2fd](https://github.com/metril/certforge/commit/731f2fd9ba77a4db9a95805e39713c711485655a))
* **web:** merge the channel type hints so the build passes ([33a1e79](https://github.com/metril/certforge/commit/33a1e7944c6a9d25ed4d21b3272a6881a951f3f7))
* **web:** offer audit.anchor_initialized in the audit action filter ([8275513](https://github.com/metril/certforge/commit/8275513b6d77b443517336d66ba8e5803bc9cdf4))
* **web:** offer only ACME CAs when registering an account ([572fd1c](https://github.com/metril/certforge/commit/572fd1cc97958013d3d3687a8ccde1838cd982d3))
* **web:** open a private CA from the keyboard on its focused row ([97a4da5](https://github.com/metril/certforge/commit/97a4da58be79eafe05befebe27bb71e1171b33b3))
* **web:** open audit events on Enter and keep useOrgSlugOf stable ([8c72634](https://github.com/metril/certforge/commit/8c72634615b24a8fc3bb25440330b73e112a6e71))
* **web:** open-only tables open on row click, guarding inner controls and text selection ([59c8536](https://github.com/metril/certforge/commit/59c8536918867f14193c191f0859cd0528c05e12))
* **web:** overview stale-poll notice, skip revoked in horizon, per-row renew/check, range presets ([0e032df](https://github.com/metril/certforge/commit/0e032df903f7a8aff9a3aa502d97ba81a5611262))
* **web:** poll monitors and refetch versions when a renewal lands ([5d7f231](https://github.com/metril/certforge/commit/5d7f23165b5775884336c9e8129e4566fa291c4e))
* **web:** prune picked API key permissions that a scope change makes ungrantable ([4322bbf](https://github.com/metril/certforge/commit/4322bbfbee82ff7f733f9566aba5f888f0297eac))
* **web:** read only the tail of the audit export to check its last line ([0fc54f8](https://github.com/metril/certforge/commit/0fc54f8388efe6feb3ddbc4f1fc1d6e3c44bcc09))
* **web:** read-only issuance defaults for viewers and confirm before discarding a draft ([f0345c5](https://github.com/metril/certforge/commit/f0345c5c1f78093f5b450520ab29b7d08f7f1370))
* **web:** refetch edit seed, keep populated lists on a failed refetch, partial import and CA load errors ([2d97bbb](https://github.com/metril/certforge/commit/2d97bbbc6a9cc1e990e0b02fb4689c2bf405f023))
* **web:** replace history when a not-found target view is dropped ([04e4e83](https://github.com/metril/certforge/commit/04e4e8351338b557084f8450876eb22b5f7e8436))
* **web:** reset the secret field to Stored after Discard or Save ([4b1f542](https://github.com/metril/certforge/commit/4b1f542503772188dc7423f37f6580657e57fa16))
* **web:** run one backup at a time and clear the command palette search on close ([bab51e7](https://github.com/metril/certforge/commit/bab51e768ae90e2490d08dabb830fa9e433d6a2b))
* **web:** safe ConfirmDestructive; only leave settings when the deleted org is in the route ([3b89b22](https://github.com/metril/certforge/commit/3b89b22d207ab395382ddb692bafbdffd76070e9))
* **web:** set aria-selected only on tables with a selection ([4740f14](https://github.com/metril/certforge/commit/4740f143cf661987ddde78b3bcd7771a8feb7b41))
* **web:** show a dash with a tooltip for layout and target without delivery read ([10ea484](https://github.com/metril/certforge/commit/10ea484fbfdcdbf51a849bf3385cca62b009b33d))
* **web:** small form and combobox fixes (double submit, group keys, step keys, tabbable hint, argv focus, paste at caret) ([b838a62](https://github.com/metril/certforge/commit/b838a62e4267332c09ba0bee5add1111ea0d2c68))
* **web:** tail an attempt's log until the fetched attempt finishes ([79d05c6](https://github.com/metril/certforge/commit/79d05c6d064e9fcae73472054e3cf75882f94203))
* **web:** toast each attention row's Check and Renew result from its own promise ([f77cc8c](https://github.com/metril/certforge/commit/f77cc8cbc88a06480291d464f1fb6a89d756c1d9))
* **web:** track in-flight Check, Renew and redeploy per row ([8cb8ede](https://github.com/metril/certforge/commit/8cb8edef851999282d0fbc04e7a30a4d28b6769b))
* **web:** validate resolver host:port and bracketed IPv6 with a port range ([b6f9e06](https://github.com/metril/certforge/commit/b6f9e06ca4e542f0d9ed0e5f4459f98fa7fd05eb))
* **web:** wire setup wizard errors, focus each step and hint at https ([4069a39](https://github.com/metril/certforge/commit/4069a39b13a82ecde6c0f636a6bd51d17389485c))
* whole-codebase review findings ([b30e3de](https://github.com/metril/certforge/commit/b30e3de0f23bc052c51b7d24999143ef96ba0490))


### Performance Improvements

* **agents:** a steady-state heartbeat reads without locks and skips the write transaction ([640c0d6](https://github.com/metril/certforge/commit/640c0d6422a3fd4e0c18ac3b12615a1c45120e13))
* **agents:** decrypt a cert key only when its grant uses it and open each target's secrets once per call ([6eb2e2b](https://github.com/metril/certforge/commit/6eb2e2b0d2f067a97347b7188b0650feed8e4665))
* **api:** keep stored secret names in a column so listing targets and channels does not decrypt ([301914f](https://github.com/metril/certforge/commit/301914fbf4a73bdd2be40527989311133003b58a))
* **api:** omit attempt logs from the attempts list and load them per attempt ([79d19f0](https://github.com/metril/certforge/commit/79d19f0f91e67759b9ed68a06619f50762a6860c))
* **audit:** index-friendly actor joins, bounded q search, trim audit indexes ([17a14db](https://github.com/metril/certforge/commit/17a14db1577212afe3f246889586b5c011862ca8))
* **authn:** throttle API key last-used writes to once a minute per key ([cb4430c](https://github.com/metril/certforge/commit/cb4430cc3629bfb0c260e3e31d25127005e490f2))
* **flow:** build the flow map in one read-only repeatable-read transaction ([9cfb135](https://github.com/metril/certforge/commit/9cfb135757fb4d6b6fbb5c1690ba0a52014f6214))
* **flow:** read the certificate page and org defaults in the snapshot transaction ([479f907](https://github.com/metril/certforge/commit/479f907d9c1b8c437c77afcd354852d82210f6b6))
* **issuance:** ARI poll reads the leaf with the due query, caches defaults, CAs and signers per run, and batches retry bumps ([9678c6d](https://github.com/metril/certforge/commit/9678c6d77cc87153858c88aa586bbb75b6e062eb))
* **issuance:** CAA check reads resolv.conf once, caches labels, looks names up in parallel ([f4fd22b](https://github.com/metril/certforge/commit/f4fd22b5ef0ea784d5c36cfab89696089de91b4c))
* **notify:** EmitBatch for the scans with per-event savepoints, and one InsertMany for the monitor scan ([b0e8fca](https://github.com/metril/certforge/commit/b0e8fca0d8be7903397fa8159da9fa1faa413743))
* **sql:** migration 00018 indexes, containment array lookups, batched DNS credential usage, SQL-side binding and key filters ([803ed78](https://github.com/metril/certforge/commit/803ed7848976abe5fa5fe552732116a78c6e5589))
* **web:** fetch the certificate picker list once instead of polling it ([75b8f86](https://github.com/metril/certforge/commit/75b8f8613dad2033edcaebf8e65848eddc634b04))
* **web:** lazy-load settings sections and skip cloning upload bodies for the CSRF retry ([c264142](https://github.com/metril/certforge/commit/c264142e9fe8245f9bae9825b7392c36475089ad))
* **web:** memoize bindings table data and resolve subjects through maps ([2ddc94c](https://github.com/metril/certforge/commit/2ddc94cba5c8a3d3757c2f7f8ecd6bc911b13899))
* **web:** Overview reads the summary endpoint and the palette searches server-side ([512c063](https://github.com/metril/certforge/commit/512c063da87596e400ed33f6ffbc0ba19e8e2561))
* **web:** poll infinite queries only while one page is loaded ([8aff8af](https://github.com/metril/certforge/commit/8aff8afafd265c98ae6c12e2e2d2432dc6cf6ca9))
* **webui:** 404 missing static files, gzip the UI, keep source maps out of the binary ([7763c13](https://github.com/metril/certforge/commit/7763c139f633a2a5e9a0a1506c84b520a269f9d3))

## [0.6.0](https://github.com/metril/certforge/compare/v0.5.0...v0.6.0) (2026-10-02)


### Features

* run backups without the key copy confirmation and show key status only when needed ([47d9348](https://github.com/metril/certforge/commit/47d934809d73cf1698bc586b7ff5d1b942315f43))


### Bug Fixes

* **web:** do not suggest removing the old key before re-encryption has finished ([ad2e977](https://github.com/metril/certforge/commit/ad2e97746442d20bed1fd814a035734709067d02))
* **web:** events table overflow, shorter labels, and plain encryption key wording ([99566a4](https://github.com/metril/certforge/commit/99566a444c3af158bb803e02accb00854381a3df))
* **web:** keep backup actions inside the status card ([7facc90](https://github.com/metril/certforge/commit/7facc90c3ba633c522dc462abe7e272d7521c8d2))
* **web:** keep the events table within its container with long channel names ([86784d5](https://github.com/metril/certforge/commit/86784d5f7a665f3e717a7ebdec53b58a6134249a))
* **web:** rename the Backup and keys settings section to Backups ([4f967a4](https://github.com/metril/certforge/commit/4f967a46cb45119d2a3196b53031d1cc71e2b69f))
* **web:** say encryption key and re-encrypt instead of KEK and rewrap ([2c7b3b3](https://github.com/metril/certforge/commit/2c7b3b342eb728a60b6acab7f9eb1b5de6cbcaf9))
* **web:** shorten the events severity filter to All, Warning+ and Critical ([055514c](https://github.com/metril/certforge/commit/055514c9b6915f59f36b3cd6caabc4aa9f12f6f0))

## [0.5.0](https://github.com/metril/certforge/compare/v0.4.0...v0.5.0) (2026-10-02)


### Features

* **web:** collapse flow lanes and groups ([c5316ac](https://github.com/metril/certforge/commit/c5316ac533c2ec5e8c35708244c76c786c77d630))
* **web:** darken the dark theme and add sidebar and raised surfaces ([407f8d9](https://github.com/metril/certforge/commit/407f8d95a2d0c5e64b00a1750be921a012eda817))
* **web:** darker theme, contained sections, and reworked Events, Flow and defaults ([559f339](https://github.com/metril/certforge/commit/559f3391fa08e77c92de6cefaba3f0a931966646))
* **web:** filter the flow map by name and problems ([ad3a07c](https://github.com/metril/certforge/commit/ad3a07cb9e569e88cb2646e9bc5d802cc72d1aec))
* **web:** frame sections in cards on a darker canvas ([89e0e0c](https://github.com/metril/certforge/commit/89e0e0c54c67af4c9e01745701690aa17162ed0e))
* **web:** make Global the base layer of issuance defaults ([592434a](https://github.com/metril/certforge/commit/592434a822e978ea9d7d807291e1cf028b796596))
* **web:** move list filters into a labelled toolbar under the tabs ([0df1ba7](https://github.com/metril/certforge/commit/0df1ba7034b7c21558f1338e177b96bb1b5b08a5))
* **web:** pick the defaults scope with a segmented control and an organization picker ([e6912e1](https://github.com/metril/certforge/commit/e6912e110ac8e2f671aadfc34c589887d94a1a7b))
* **web:** rebuild the events page as a filterable table ([74762de](https://github.com/metril/certforge/commit/74762de1820571702517bf64b0b5e72304ffe8b7))


### Bug Fixes

* **web:** associate filter labels with their controls and allow clearing on mobile ([5f30b25](https://github.com/metril/certforge/commit/5f30b2564366838aea4664e3e6b687d64c837de9))
* **web:** keep flow filtering fast and collapsed groups keyboard reachable ([61db069](https://github.com/metril/certforge/commit/61db06984259ce4ae5a189fe58f2933b1cf9cc58))
* **web:** keep the events table from scrolling sideways at medium widths ([abd8dc3](https://github.com/metril/certforge/commit/abd8dc3a8368c6d451555389b1dae15c80e3aa03))
* **web:** never pin shipped defaults on save and correct unknown organization links ([d25b331](https://github.com/metril/certforge/commit/d25b331c59e0f93c42427ff443973721ac47847d))
* **web:** show an unset propagation wait as the DNS provider's own timeout ([9020189](https://github.com/metril/certforge/commit/9020189335e5df3152a80995124e71510a5b4168))
* **web:** show unset defaults as a short state with a tooltip ([19f0223](https://github.com/metril/certforge/commit/19f02232476dac98eb967a96e2cf5e4a6c299a6b))
* **web:** stop the ACME accounts table scrolling sideways ([6bfb393](https://github.com/metril/certforge/commit/6bfb3932efa4bea0cf66ec02e6c9d6d689a43456))

## [0.4.0](https://github.com/metril/certforge/compare/v0.3.1...v0.4.0) (2026-10-02)


### Features

* **api:** add GET /orgs/{orgId}/flow contract ([1d45609](https://github.com/metril/certforge/commit/1d456092bc20476b67e8ae343f6291b850b59ab5))
* **api:** build the org flow map from existing stores ([12fcbf4](https://github.com/metril/certforge/commit/12fcbf46dc197e5cf09b020ed2018dc34c5c86f2))
* **api:** say something true in Flow node statuses ([71b896d](https://github.com/metril/certforge/commit/71b896d3e97c87fa7b3365b9321f32db034c20b8))
* **api:** serve the built-in issuance defaults from the effective endpoint ([9da7923](https://github.com/metril/certforge/commit/9da79238f693978f8987c6751daf53e5239745ca))
* **web:** add control border, field and selected tokens ([b1c75d5](https://github.com/metril/certforge/commit/b1c75d56b7b007d3c31a1858d9276d802a29715e))
* **web:** add Flow system-map page with path highlighting ([32c5f39](https://github.com/metril/certforge/commit/32c5f396b54ee326b32b2d4c9a62e7c5ea0cb9ce))
* **web:** add PageHeader tabs and filters, PrimaryCell and FormSection ([e79ef8a](https://github.com/metril/certforge/commit/e79ef8af320abada86666f5761b3e0d839840f17))
* **web:** clarify server defaults with a level chain and Global-first tab ([abe5d65](https://github.com/metril/certforge/commit/abe5d659ca766a75bbbdf9dee7d50f32c9fb88ac))
* **web:** confirm before navigating away from a dirty form sheet ([bd6c0bb](https://github.com/metril/certforge/commit/bd6c0bba2045a5eba6c448476e079700e8130a1a))
* **web:** declutter alerts pages and move filters to the tab line ([30112d6](https://github.com/metril/certforge/commit/30112d688506bd5eaf38d236065550c072f0a5e2))
* **web:** declutter certificates and clients lists ([190faa0](https://github.com/metril/certforge/commit/190faa0d392e722ec96f09e103bd2d8b623ac0dd))
* **web:** declutter delivery lists; shorten merged help copy and fix type errors ([71c7336](https://github.com/metril/certforge/commit/71c73362b457e23caf2979a61c160b9fbf74151f))
* **web:** declutter issuers pages and move the CA filter to the tab line ([67a96c1](https://github.com/metril/certforge/commit/67a96c1d09685c5f4a42532a94d3ee03146b4d68))
* **web:** give inputs, buttons, tabs and segments visible boundaries ([fea8969](https://github.com/metril/certforge/commit/fea89699923b664247851668fb662b0e5208d0b5))
* **web:** group inheritable issuance fields into sections with Reset section ([59e6d33](https://github.com/metril/certforge/commit/59e6d33996c3f4dfccbccf56d0b5aff2b22e0b6d))
* **web:** guard form side panels against accidental close ([4deffe1](https://github.com/metril/certforge/commit/4deffe12888585af36ae4e3064e017dc20f0c613))
* **web:** move optional sheet fields under a closed Advanced section ([0a61baa](https://github.com/metril/certforge/commit/0a61baacad55831dde043ed43bcf04686bb73cc6))
* **web:** regroup Overview into status row, needs attention and insights tabs ([06e962f](https://github.com/metril/certforge/commit/06e962fe532476acf6cd710c775cda1e2c3c7964))
* **web:** UI clarity pass and Flow system map ([454df82](https://github.com/metril/certforge/commit/454df823188fc0034d3ac2457e5da4c6dc8175dc))


### Bug Fixes

* **api:** keep pending deliveries and full issuer usage in Flow statuses ([64e19a5](https://github.com/metril/certforge/commit/64e19a57badd5388df6d1eca1b9fc8b3a151bcae))
* **api:** per-certificate delivery edges and channel coverage flag on flow map ([6bb7ffb](https://github.com/metril/certforge/commit/6bb7ffb3ca31fce4210f9c64ad7828897a81d421))
* **web:** do not show built-in defaults as unset while they are unknown ([eeb7462](https://github.com/metril/certforge/commit/eeb746222e261f451032265889823ea63e12d292))
* **web:** draw default Flow connectors in the control-border colour so they read in the light theme ([d07b461](https://github.com/metril/certforge/commit/d07b461e03892d6b219b1dd42191983fb0f064d9))
* **web:** flow edge status follows the selected path; trace channels from delivery and client starts ([e99d49f](https://github.com/metril/certforge/commit/e99d49fa95f0970bebe1c9977918145086bbba2f))
* **web:** give ListInput the standard field background, hover and focus border ([13e5733](https://github.com/metril/certforge/commit/13e57337850b15a6c8057d9dbef30a397e883acb))
* **web:** keep segmented option labels on one line and wrap the control onto extra rows ([22bbdf3](https://github.com/metril/certforge/commit/22bbdf34790ac4beb6aab5e3d63ccfe7bdf35671))
* **web:** keep the page-title help icon out of the heading's accessible name ([ec93d78](https://github.com/metril/certforge/commit/ec93d78f709e303d4874b8f9414c6e5097a0b297))
* **web:** restore Enabled switch, column help tooltips and full layout paths lost in the declutter ([96aa3b6](https://github.com/metril/certforge/commit/96aa3b6c9af1e091ebde429998ef5e0ef65bab7c))
* **web:** show one source badge per default field and move the chain into its popover ([ad8e98e](https://github.com/metril/certforge/commit/ad8e98ec6741990e29ce71d3c37efee2ca34e22a))
* **web:** stop the channel type chip overflowing its column ([133de0e](https://github.com/metril/certforge/commit/133de0e630350a108f187eaa6df8301f607164ad))
* **web:** stop untouched target and layout edits raising a discard prompt ([d96d623](https://github.com/metril/certforge/commit/d96d6239ff34f4a85c21fd238699f9440cbe22c4))


### Performance Improvements

* **api:** count issuer use for the flow map with a narrow query ([a0546db](https://github.com/metril/certforge/commit/a0546db0ddceed7d484334874b93aaf27c29923e))

## [0.3.1](https://github.com/metril/certforge/compare/v0.3.0...v0.3.1) (2026-10-01)


### Bug Fixes

* **issuance:** store and serve an empty attempt timeline as [] not null ([352b580](https://github.com/metril/certforge/commit/352b580e5aa80f92fd054051cfb79c31d6669936))
* **issuance:** store and serve an empty attempt timeline as [] not null ([ec5b9d8](https://github.com/metril/certforge/commit/ec5b9d8a9f53b45a6f6932b0479ddf042dc35fb5))

## [0.3.0](https://github.com/metril/certforge/compare/v0.2.0...v0.3.0) (2026-10-01)


### Features

* **api:** add DNS credential secret reveal endpoint ([3ebe4d7](https://github.com/metril/certforge/commit/3ebe4d724d1a71a400ebe0211ce88757047b24aa))
* **authz:** add global-only dnscreds:reveal action and API key scope ([15bb876](https://github.com/metril/certforge/commit/15bb876c79f2ca98817a79428c526e5471d99700))
* show/hide secret inputs and reveal stored DNS credential secrets ([9a3a2e6](https://github.com/metril/certforge/commit/9a3a2e643ef318ba8b807a202c6fc883dc2c115d))
* **web:** reveal stored DNS credential secrets ([0f398f1](https://github.com/metril/certforge/commit/0f398f154f4cc403aa5f906d2f231f56d086fd46))
* **web:** show/hide toggle for secret inputs ([e8a68c0](https://github.com/metril/certforge/commit/e8a68c0d7ceea803f9553c193589a691d3626b2c))


### Bug Fixes

* **docs:** generate the secret reveal note in dns-providers.md ([93ecb22](https://github.com/metril/certforge/commit/93ecb22404f961aaac2a611b7c1f6d4612c6fc6f))
* **web:** keep revealed secrets out of the mutation cache ([d3d5d99](https://github.com/metril/certforge/commit/d3d5d992fde7ec6c560aac1af3753faed7c3e58e))

## [0.2.0](https://github.com/metril/certforge/compare/v0.1.0...v0.2.0) (2026-09-30)


### Features

* **challenge:** canonicalize DNS aliases and require a complete auth method ([a63ab0c](https://github.com/metril/certforge/commit/a63ab0ca3d11372518e8e39382ccc25cd127e645))
* **challenge:** parse auth methods and alias-of from provider schemas ([94cc1db](https://github.com/metril/certforge/commit/94cc1db7165273198a8c9d8cb00ad50e5e237d5e))
* **issuance:** map missing auth method and alias conflict to 422 ([a7105a6](https://github.com/metril/certforge/commit/a7105a6beaed77952c856f549b5f53195ede3d74))
* **tools:** derive DNS auth methods and aliases in gen-lego-schemas ([268ddcf](https://github.com/metril/certforge/commit/268ddcf998e3f40512ad9af5abef5502389f6b82))
* **web:** auth method helpers for DNS provider schemas ([1e2aeca](https://github.com/metril/certforge/commit/1e2aecae419e8900c0c257acd5cfc1ce61bdc132))
* **web:** auth method switcher and Advanced section in credential sheet ([ef55ddd](https://github.com/metril/certforge/commit/ef55ddd07216597efab92717af06d43c4b24058a))


### Bug Fixes

* **challenge:** canonicalize legacy alias-keyed stored DNS credentials ([7612bfb](https://github.com/metril/certforge/commit/7612bfb1a70a92e98431bd6f073a8085786c576e))
* **tools:** require every credentials field in a DNS auth method or hide server-file inputs ([1dce0e6](https://github.com/metril/certforge/commit/1dce0e62ad1446983310945543354cf280518307))
* **web:** give each credential form only its own keys and drop additionalProperties ([86444b4](https://github.com/metril/certforge/commit/86444b452edcbf9f8aa34ce707df4eee1d58915a))
* **web:** submit only the active method and advanced keys ([855b68b](https://github.com/metril/certforge/commit/855b68b819775d12a236daa79973141f5328cd0f))

## 0.1.0 (2026-09-30)


### Features

* **cfctl:** stamp and print the build version ([d65b62b](https://github.com/metril/certforge/commit/d65b62bfbd91118493f1f81e38c9f89f5189d387))

## [Pre-release history]

### Added
- Design specification, progress tracker, and repository scaffolding.
- Go module, certforge command skeleton, Makefile, golangci-lint config, CI workflow, development guide, ADRs 0001 and 0003.
- Bootstrap configuration from CF_* environment variables with KEK from env or file.
- Postgres pool, embedded goose migrations (orgs, sites, users, sessions, role bindings, settings, audit events), sqlc code generation, migrate command.
- Envelope encryption (AES-256-GCM DEK per secret, static KEK wrapper) with a compact blob format.
- Settings store with encrypted secrets, JSON-Schema-validated sections (general, backup), and KEK canary.
- Local admin argon2id passwords, Postgres-backed sessions, CSRF enforcement, and request principal middleware.
- Role-based authorization with org-scoped bindings (authz.Can).
- Append-only, hash-chained audit log with chain verification.
- OpenAPI spec with generated strict server, problem+json errors, Swagger UI at /api/docs, meta schema registry, org listing.
- Local admin login, logout, /auth/me with CSRF token, and schema-driven settings GET/PUT endpoints.
- First-run setup endpoints (status, complete) and the bootstrap-admin command.
- serve and healthcheck commands, /healthz and /readyz (DB and KEK canary), embedded web UI handler with SPA fallback and placeholder page.
- Server container image, compose stack with Postgres 16, test overlay with Pebble and challtestsrv, e2e health test.
- Architecture overview and documentation index.
- Issuance database schema: CAs, ACME accounts, DNS credentials, org issuance defaults, certificates, versions, attempts, manual-dns records.
- Routing challenge provider: per-name verification rules (`*`, `*.zone`, `zone`), first match wins, uncovered names rejected before ordering.
- JSON Schemas for all lego DNS providers, generated from lego's metadata, served under `dnsProviders` in `GET /api/v1/meta/schemas`, and documented in `docs/dns-providers.md`.
- DNS credential handling: schema-validated config, write-only secrets with the `__unchanged__` sentinel, and lego provider construction with an isolated environment.
- manual-dns verification: TXT records shown to the operator, attempt resumes on confirmation, fails after 1 hour without it.
- ACME signer on lego v4 with CA presets (Let's Encrypt, staging, ZeroSSL, Buypass, Google Trust Services, SSL.com, custom), EAB registration and Retry-After capture. Cancelling the issuance context now aborts an in-flight CA call promptly, not just manual-dns waits.
- PEM rendering of cert, chain, fullchain, key and combined parts, with deterministic zip bundles.
- Issuance defaults at global, org and certificate level with per-field source, renewal policy (days or percent), and exponential backoff honouring Retry-After.
- Issuance data layer with org scoping, sealed EAB HMACs, account keys and DNS secrets, and delete protection for referenced CAs, accounts and credentials.
- Issue worker: per-attempt step timeline, sealed certificate versions, next renewal from policy, failure backoff with Retry-After.
- Renewal scheduler: river periodic scan every 5 minutes, one unique issue job per certificate, expiry marking and stale-attempt cleanup.
- Issuance service facade (account registration, certificate create/update with auto-enqueue, DNS credential test) and `serve` wiring: river client started and gracefully stopped alongside the HTTP server, `db.Migrate` now also applies river's schema.
- API: CA presets, CAs with EAB, ACME account registration, org issuance defaults and effective defaults with sources.
- API: DNS provider credentials with write-only secrets, stored-secret names, and a live TXT test.
- API: certificates with multi-SAN and wildcard names, per-name verification rules, renew now, versions, attempts with step timeline, PEM/zip downloads with audited key export, and manual-dns records and confirmation.
- End-to-end issuance test that drives the running compose server through its own HTTP API against Pebble and challtestsrv (issuance, chain, SANs, key type, forced renewal, failure backoff); the e2e server image carries the challtestsrv DNS provider.
- Web UI scaffold: design tokens for light and dark themes, Atkinson Hyperlegible fonts, pre-paint theme selection, and a lint rule that blocks native checkboxes and radio buttons.
- Web UI API client generated from the OpenAPI spec, with CSRF headers, problem+json errors, and a single sign-in redirect on session expiry.
- Web: single sign-on button on the login page with the local admin behind Break-glass login, and readable OIDC error messages.
- Web: permission checks mirror server roles per org from /auth/me bindings.
- Web UI sign-in page, first-run setup wizard, and session-expiry redirect that returns to the page you were on.
- Web UI shell: grouped sidebar with icon rail and mobile drawer, user menu with System, Light, and Dark themes.
- Web UI controls: switches with state text, selectable chips, searchable comboboxes, write-only secret fields, copy buttons, and type-to-confirm dialogs.
- Web UI status chips (icon plus word) and the validity bar with renewal window, now notch, and successor ghost.
- Web UI issuers: CA preset cards and custom ACME directories with trust bundle and EAB, and ACME account registration.
- Web UI schema-driven forms: switches, segmented controls, chips, and write-only secrets generated from provider JSON Schemas, and a searchable DNS provider picker.
- Web UI DNS credentials for every lego provider, with forms generated from provider schemas, usage counts, and a zone test.
- Web UI settings: General (base URL, read-only organizations list) and Backup (KEK status from `/readyz`, escrow-confirmed switch) from server schemas, and issuance defaults with Global and Org tabs, per-field inherited-value badges sourced from the effective-defaults endpoint, and override/reset-to-inherited controls reused by the future certificate wizard.
- Web UI certificates list: status and search filters in the URL, removable filter chips, saved views, validity bars, click and shift-click selection, and bulk renew or delete.
- Web UI name entry for new certificates: paste lists, chips grouped by registered domain, wildcard and IP markers, and a drag-to-set common name.
- Web UI verification rules: ordered, draggable rules per name pattern with per-zone credential pre-fill, a coverage panel, and credential creation without leaving the wizard.
- Web UI certificate wizard: four steps with a live summary rail, per-certificate overrides with inherited sources, review, duplicate from an existing certificate, and an edit mode that loads an existing certificate into the same wizard and saves with `PUT` (a name change shows a one-line "will issue a new certificate" notice and reissues; anything else applies at the next renewal).
- Web UI attempt viewer (step timeline, ACME error explanations, searchable raw log) with 2-second polling while an attempt runs, and the manual-dns records card.
- Web UI certificate page: header with validity bar and Renew now, Overview, Versions, Attempts, and Settings tabs, and PEM download with part chips.
- Web UI overview: health strip, needs-attention queue with pinned manual-dns cards and inline Renew now, status filters, 90-day expiry horizon with brushing, upcoming renewals; command palette (Ctrl or Cmd K) and g o, g c, n c shortcuts.
- Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Strict-Transport-Security (over TLS or behind X-Forwarded-Proto: https) on every response.
- Server image builds and embeds the web UI; Playwright smoke test covers sign-in, the certificate list and detail, attempts, and PEM download in light and dark themes.
- Write-only secret fields in settings sections, encrypted at rest and reported as storedSecrets.
- Site, role binding and API key permissions; OIDC group role bindings; /auth/me lists bindings with their scope.
- OpenAPI spec documents problem+json error responses on every operation, enforced by a test.
- Settings → Authentication section (OIDC issuer, client, scopes, groups claim, session lifetime, trusted proxies); audit IPs honour X-Forwarded-For only from trusted proxies.
- Per-client login rate limit, revocation of a user's other sessions on login, configurable session lifetime, GET /auth/methods.
- OIDC auth-code flow with PKCE, nonce, and an HMAC-signed state cookie; in-process fake OIDC provider for tests.
- Single sign-on: OIDC login and callback with user upsert, group capture, safe return paths, and a connection test; ADR 0006.
- Users API: list users; disable or re-enable a user, revoking their sessions immediately.
- Audit API: filtered keyset list, CSV export with formula neutralization (audited), and cached chain verification.
- Web: Settings → Access with the users list and disable switch.
- Web: role bindings list, add sheet and removal.
- Web: Settings → Authentication with a write-only client secret, connection test, redirect URI, and group mappings.
- API: `GET /auth/methods` now returns `oidcCallbackUrl`, the redirect URI to register at the identity provider.
- Web: API keys tab with scoped creation, a copy-then-acknowledge secret dialog, and revocation.
- Web: org create, rename and delete, and per-org sites, in Settings → General.
- Web: All orgs switcher entry with read-only cross-org Overview and Certificates.
- Web: audit log page with URL-synced filters, a before/after event diff, hash-chain status, CSV export, and deep links; Audit log enabled in the sidebar and command palette.
- `GET /audit/{id}` fetches one audit event by id; 404 (never 403) whether it's missing or not visible to the caller.
- Web: Recent activity (last 20 audit events) on the Overview.
- E2E: Playwright single sign-on through dex and the audit log page.
- Agent wire protocol package, certificate version listeners, delivery permissions and API key scopes, and the Agents settings section.
- OpenAPI contract for clients, grants, deployments, hook runs, output layouts, deploy targets, hooks and the agent CA.
- Internal agent CA with envelope-encrypted keys, rotation and retirement, and the Phase 3 tables (clients, enrolment tokens, layouts, deploy targets, hooks, grants, deployments, hook runs).
- Clients API: create with a one-time enrolment token, list with site, status and search filters, rename, revoke, re-enrol and delete.
- mTLS agent listener on CF_LISTEN_AGENT with token enrolment, certificate renewal and an automatically renewed server certificate.
- Output layouts, the Traefik file-provider deploy target (schema in /meta/schemas) and agent hooks, with shared rendering and digests for drift.
- Grants with deployments, desired revisions and sync nudges; certificate versions, layout, target and hook changes re-render every affected grant; certificate list grant counts.
- Agent sync endpoints (assignments, audited bundles, reports, heartbeat) with drift detection, auto-remediation and hook run history.
- Agent WebSocket hub: hello with agent facts, sync nudges, revocation close, keepalive and eviction; clients report whether their agent is connected.
- certforge-agent enrolment with CA pinning, mTLS client, certificate renewal and status.
- Agent atomic file writer with owner and mode, the Traefik file-provider target, and allowlisted, shell-free hooks with timeouts and capped output.
- CF_WRITE_ALLOW: the agent confines every file write and remove to allowlisted directories (symlink-safe), refusing with a clear error when it is unset.
- certforge-agent run and pull: level-triggered reconcile with removal of withdrawn grants, heartbeats, certificate renewal, trust bundle updates and reconnect with jittered backoff.
- certforge-agent container image (distroless, /data volume) and build targets.
- Web: API layer for clients, grants, layouts, deploy targets, hooks and the agent CA, with shared connection and deployment status chips.
- Web: Clients list with connection, site, drift and last seen, and Enrol client with copyable docker run and Compose snippets and a live wait for the agent.
- Web: client detail with connection, agent and certificate facts, and rename, site, re-enrol, revoke and delete.
- Web: client certificates tab with deployment state, expected against installed files for drift, redeploy and remove.
- Web: grant several certificates to a client at once with layout, deploy target, hooks and auto-remediation, and edit grants.
- Web: client hook run history with output, client activity, and Phase 3 audit actions in the Audit log filters.
- Web: Delivery section with deploy targets built from each type's schema.
- Web: file layout editor with ordered PEM parts, owner, group and mode, path checks and a world-readable key warning.
- Web: hooks with an argv editor, phase, timeout and an allowlist warning.
- Web: Settings → Agents with the agents section, listener certificate, and agent CA rotation and retirement.
- Web: certificate Deployments tab, a real Grants column, client problems in Overview's attention queue and a listener certificate warning.
- Issuance settings section and schema for formats, challenges, CAA, rate ledger and ARI.
- OpenAPI contract for exports, uploads, imports, rate ledger and new challenge methods.
- DER, PKCS#12 and JKS renderers.
- DER downloads and PKCS#12/JKS exports with audited key export.
- Layouts render DER, PKCS#12 and JKS files with a stored password and extra certificates.
- http-01 verification served by CertForge, and tls-alpn-01 rules.
- Agents can be asked to serve http-01 and tls-alpn-01 challenges.
- certforge-agent serves http-01 and tls-alpn-01 challenges; Traefik target routes ACME requests to it.
- A version-less grant's Traefik ACME router file reaches the agent through Assignments (`versionId: null`) and installs with no bundle fetch, so the first issuance can validate through Traefik.
- One certificate can mix dns-01, http-01 and tls-alpn-01 per rule.
- CAA pre-check before ordering.
- Local rate-limit ledger with Let's Encrypt defaults.
- ACME Renewal Information schedules renewals and marks replacements.
- Upload externally managed certificates as PEM or PKCS#12.
- Download sheet offers DER, PKCS#12 and JKS with generated passwords.
- Verification rules choose DNS, manual DNS, HTTP or TLS-ALPN per rule.
- Attempts explain CAA and rate-limit failures and show rate-limit usage.
- Upload PEM or PKCS#12 certificates from the web UI.
- Import certificates from acme.sh or certbot archives with a preview.
- Command palette imports and uploads certificates; Playwright covers exports, uploads and imports.
- Vault HTTP client for Transit, KV v2, PKI, AppRole and token auth.
- Private CA creation, import, rotation, revocation and public CRLs.
- Certificates issue from private CAs without ACME steps.
- Server-side deploy target framework and the Vault KV target.
- Create Built-in and Vault PKI CAs from the CAs screen.
- Private CA detail with trust bundle, CRL URLs and rotation.
- Revoke versions issued by a private CA.
- Settings → Integrations configures and tests the Vault connection.
- Settings shows the encryption key, previous keys and rewrap progress.
- Vault KV deploy target in the web UI.
- Grant certificates to server-side targets from the target's detail.
- Web API layer for alerts, monitors, events and backups.
- Alerts area with a notification channels table.
- Create, edit and test notification channels in the web UI.
- Manage external TLS monitors and run a check from the web UI.
- Deploy targets can store encrypted secrets.
- Shared deploy target registry with write-only secret handling.
- Traefik and Vault KV targets come from the shared registry.
- The deploy target sheet shows where each type runs, locks it after create and keeps stored secrets.
- Playwright covers deploy target runs-on chips and the Vault KV and Traefik sheets.
- Phase 7B Playwright fix round: `issuers.spec.ts` and `targets.spec.ts` locators updated for the type segment's new accessible name (type name plus its runs-on chip) and the below-`md` card list (a card's own `<li>` has no accessible name, so the 375px Grants lookup targets the button directly); a disabled runs-on radio's hover now waits for the sheet's slide-in animation to settle before forcing the hover.
- Phase 7B batch-2 review fixes: `targets.spec.ts`'s 375px test now also checks the open sheet's own box for overflow, not just the page (the sheet scrolls internally and never widens the page), and seeds its own target instead of depending on another spec file's leftovers.

### Changed
- Deploy target rows show where each target runs and stack as cards on phones.
- Session audit actions are now session.login, session.login_failed, session.logout and session.revoked; public routes no longer require a CSRF token.
- Web UI settings: `SettingsPage.tsx`'s `SECTIONS`/`SectionSlug` moved to a small `sections.ts` so the settings route's `beforeLoad` no longer drags the whole Issuance defaults section (and `tldts`) into the app's main chunk; the build's largest chunk drops from 977 kB to under 400 kB, with no chunk over the 500 kB warning threshold, and `npm run build` now fails if `tldts` reappears in an eagerly-loaded chunk (`web/scripts/check-chunks.mjs`).
- Audit chain is HMAC-SHA256 keyed from the KEK; existing events are re-chained once at startup (ADR 0008).
- 4A final fix wave: `updateLayout` 422s when an update would make the layout need a key a live grant's certificate doesn't have; the Traefik ACME router now matches `Host()` on the certificate's own names instead of every host, and listens on every entrypoint instead of only `web`; `via` is optional again and ignored outside http-01; a certificate rename locks its rule clients `FOR UPDATE` up front so two concurrent renames sharing a client no longer deadlock.
- Web API layer for exports, uploads, imports and the rate ledger.
- 4B final fix wave: `<Tabs>` on the certificate detail page now has `min-w-0`, fixing a 375 px overflow that traced to it (not the Download sheet); an agent webroot's trailing slash is stripped on blur so it matches what the server accepts; Coverage and the Verification summary are hidden for unmanaged certificates instead of showing a false "No matching rule"; the layout password's Remove button now shows disabled with a tooltip instead of being hidden while a keystore file needs it; its non-ASCII JKS rejection now says "ASCII characters only." instead of "At least 6 characters."; and its generated password gained a Copy button.
- The overview health strip shows a degraded Vault connection.
- The certificate wizard skips verification for private CAs.
- Phase 5B batch 1 review fixes: a Built-in CA's edit form now seeds only the localca schema's own fields, not the read-only `imported`/`issuingPem`/`retired`/`revokedCount` `additionalProperties: false` rejected — Save silently did nothing for every existing Built-in CA; the private CA detail sheet no longer crashes for a never-rotated CA, whose `retired` list is `null` on the wire, not `[]`; its two disabled-control tooltips (no CRL / cannot rotate an imported CA) now use the standard help tooltip body, keeping their "Learn more" link; the locked-type hint reuses its `help.ts` entry instead of a duplicated string.
- Phase 5B batch 2 review fixes: the wizard's Coverage summary reads "Not needed" for a private effective CA instead of a false "0 of N names" alert; revoking a private-CA version now also refreshes the CA's own revoked count; the Verification-mode tooltip keeps its "Learn more" link; the dimmed rules editor and coverage panel are now `inert`, not just visually dimmed, so keyboard users can't edit them; and a certificate loaded with a stale ACME account override on an already-private inherited CA has it cleared automatically instead of 422ing on an unrelated save.
- Phase 5B batch 3 review fixes: a section with a stored Vault token could never switch to AppRole (and vice versa) — Settings → Integrations now drops the inactive auth method's field from both Save and the connection test instead of just hiding it, and the "re-enter the token" error lands on whichever secret field is actually visible instead of always the (possibly hidden) token field; the connection test result no longer clears itself on an unrelated background refetch; previous-key chips on the encryption key card now truncate with the full id on hover.
- Playwright covers private CAs, Vault settings, the keys card and server grants.
- Phase 5B batch 4 review fixes: a deploy-target detail sheet's Edit layout action is now also disabled without `keys:export` on an `includeKey` target, matching New server grant's own gating; its header now shows the target's type visibly, not just to screen readers; a private CA's expiry line no longer shows a different day count than the validity bar just above it; the Vault KV target form's Include private key switch now shows its own `help.ts`-sourced tooltip instead of the (now dead) `target.includeKey` entry going unused.
- Phase 5B final review fixes: creating or removing a server grant now also refreshes the deploy targets list and its "Used by" counts and Delete blocking, not just the grant list and certificates.
- Phase 7A batch 1 review fixes: creating or updating a deploy target without an optional secret field no longer 422s (an omitted secret with no stored value is left absent, not treated the same as `__unchanged__`); the agent no longer treats a non-Traefik target as Traefik just because its config happens to decode as one; `TestAgentImports` and the product-registry tests now check the actual `cmd/certforge`/agent registry constructors instead of a copy built in the test.
- Deploy targets take write-only secrets and a runs-on choice.
- Server-run deploys go through the shared registry.
- Agents render deploy targets through the shared registry.
- Phase 7A batch 2 review fixes: a failed server-run deploy no longer hands river the raw, unredacted cause (only logged and stored under `river_job.errors`) — it now returns the same redacted message already stored on `last_error`; a deploy target's URL-policy 422 no longer echoes the rejected URL (which may carry userinfo or a query-string token) and now names the field instead; a deploy target type's own `Parse` validation error is now redacted of the request's own secret values before it reaches the problem body, the same as every other target error; the agent's grant-id check now compares the assignment's actual `uuid.UUID` against the zero value instead of a string comparison that could never fail.
- Server-run deploy failures notify immediately.
- Regression e2e for registry-driven deploy targets.
- Phase 7A final review fix wave: the immediate `deploy.failed` notification now strips an embedded Vault/target transport URL the same way the hourly scan's backstop already did, instead of only the scan winning that redaction when it happened to fire second; a deploy target update's `Parse` error is now redacted against the currently stored secrets too, not only the raw request's own, so a stored write-only secret an `__unchanged__` update's validation error echoes back can no longer reach a 422 body; the "re-enter the secret" docs and OpenAPI description now say a URL change specifically, matching what `validTarget` actually enforces.
- Schema forms share one stored-secret helper; secret defaults show only as placeholders.
- Server grants follow each target type's key policy.

### Fixed
- `authn.Limiter.Allow` read its rate/burst config before taking its lock, racing `Reconfigure`; the check now happens under the lock. Rate-limited login attempts are now audited as `session.login_failed` (`reason: rate_limited`) instead of leaving no record. The limiter's per-key map is now capped at 100k entries, evicting the least-recently-seen key once full, so distinct source addresses cannot grow it without bound.
- Deleting a CA or ACME account locks the row for the whole count-then-delete in one transaction, so a concurrent `acme_accounts` insert (an actual foreign key) cannot slip a new reference in between the check and the delete.
- Closed the remaining half of that race: writers that store a `caId`/`accountId` reference in jsonb instead of a foreign key (org issuance defaults, the global `issuance_defaults` section) now take a `FOR KEY SHARE` lock on the referenced row before validating and writing, so a CA/account delete's `FOR UPDATE` lock blocks them (and they block it) until one side finishes; a delete's own "is this still referenced" checks now also run inside its own transaction. `PUT /settings/issuance_defaults` validates the global section with the new transactional `(*issuance.Store).ValidateGlobalDefaultsTx` (referenced CA/account/DNS credential rows must exist) and writes it through the same transaction, not just against its JSON Schema.
- A syntactically malformed `caId`/`accountId` in `PUT /settings/issuance_defaults` (the section schema's `format: uuid` is an annotation, not an enforced assertion) now returns 422 like every other invalid value on the section, not 400.
- `NextRenewAt`'s percent-mode renewal calculation no longer overflows for a very large certificate lifetime; a step returning to a non-terminal status no longer keeps a stale `FinishedAt`; a `Timeline` save now runs while the lock is held so concurrent updates can't land out of order; the `issuance_defaults` settings schema now caps `renewPolicy.value` at 99 in percent mode; DNS credential config errors are classified by error type, not by matching substrings; writes to global or org issuance defaults now verify that a referenced CA, ACME account or DNS credential row actually exists, and deleting one now also checks the global defaults section.
- `FinishAttempt` now only closes an attempt still `outcome = 'running'`, so a second finish call (for example a panic recovery racing the worker's normal error path) cannot silently overwrite an already-recorded outcome.
- `LockLayoutForGrant`/`LockTargetForGrant` now lock the layout/deploy target `FOR SHARE` instead of `FOR KEY SHARE`, which Postgres treats as compatible with the `FOR NO KEY UPDATE` an update takes implicitly: the old lock never actually serialized a layout or deploy target PATCH against a concurrent grant create referencing the same row, which could leave the grant rendered from stale, pre-update file paths.
- Agent grants gain a `redeploySeq`, bumped by Redeploy and by auto-remediation: the agent now redeploys only when its version, redeploySeq or file list actually changed, never because an on-disk file looks different (that is drift, reported through the heartbeat, and only auto-remediation forces a redeploy for it). Without auto-remediate, a drifted deployment now stays `drift` until Redeploy instead of possibly self-healing on the next reconcile. Redeploy is now documented as an unconditional force reinstall (rewrites every file, re-runs hooks) rather than a plain "mark pending".
- `DELETE /orgs/{orgId}/grants/{id}` gains a `force` query parameter that hard-deletes a removal-pending or still-live grant at once instead of waiting for the agent to confirm, for an agent that is gone for good; revoking a client now also does this automatically for all of its removal-pending grants. Both are audited with `forced: true`.
- An agent's WebSocket connection now re-checks its certificate's serial on every message, not only at connect, so a certificate a renew replaces is refused mid-socket instead of only on the next fresh connection. A hook run report with an unrecognised phase is now rejected (logged, not stored) instead of being recorded as-is; the agent listener shuts down before the WebSocket hub does, so a new connection can no longer be accepted into a hub that is already shutting down.
- A grant whose deploy fails no longer loses track of the files its last successful deploy wrote; if the grant's paths change while it keeps failing, those old files are still cleaned up once a deploy for it finally succeeds, instead of being silently orphaned on disk.
- Final review fixes: published Pebble's e2e management port only (not the ACME port), closed a setup/bootstrap-admin takeover gap (bootstrap-admin now refuses before setup completes; Complete revokes a pre-existing admin's sessions), added resource-exhaustion limits on public auth routes (body size, password length, argon2 concurrency, server timeouts), made the KEK canary write insert-if-absent, made audit-write failures log-and-continue, and corrected several doc inaccuracies.
- dex e2e, fix round 1: the OIDC test now re-enables the oidc-user after its disabled-session check instead of leaving it disabled (the Phase 2B Playwright suite reuses the same user against the same running stack), asserts the audit export's `X-Audit-Truncated` header reads `false` and that the audit list response never sets it, requires exactly 401 (not just non-200) from a revoked API key's bearer call, and the dex login form POST now checks for a 302/303 status and a parseable `Location` header (reporting the response body on failure) instead of assuming both. `deploy/compose.test.yaml`'s `certforge` service now also `depends_on` dex's healthcheck, not just Postgres's.
- Argon2 timing-equalizer hash no longer contends for the argon2 concurrency semaphore, so it cannot be permanently disabled by a saturated first call; the semaphore's release closure now captures the channel it acquired instead of the package variable; the KEK canary write is now insert-or-fill, treating a `crypto.canary` row with a NULL secret as absent; `bootstrap-admin` docs and help text now say "reset (after setup)" instead of "create or reset".
- Web: certificate detail's Renew now and Delete are gated by `certs:issue`/`certs:write` in the certificate's org (disabled with a tooltip, matching the key/combined download parts' `keys:export` gate), not shown enabled to every signed-in user regardless of role.
- Deleting a DNS credential now locks the row for the whole count-then-delete in one transaction, and writers that store a `dnsCredentialId` reference in a rule (org and global issuance defaults) take a `FOR KEY SHARE` lock on it before validating and writing, closing the same race already closed for CAs and accounts; `validateDefaultsTx`'s rule check previously validated referenced DNS credentials through the pool while the rest of the transaction held its locks through a different connection, so the rule check took no lock at all (unlike the CA/account checks beside it) and could not block a concurrent delete — it now runs through the transaction's own queries. `TestDNSCredential` now always runs `CleanUp`, even when `Present` failed partway through, so a failed test never leaves the record behind.
- Web audit log, fix round 1 (review): the chain status chip (and its `/audit/verify` request) now only renders for a caller with global `audit:read`, matching the endpoint's own 403 for an org-scoped auditor; a mid-stream export failure (a trailing `#error,...` row) now shows an "Export incomplete" notice chip instead of silently downloading a truncated-looking file; the search box is debounced (250ms) and URL-synced with the same `pushedQ` pattern as Settings → Access; a deep link's `?event=` fetch only shows the "doesn't exist" notice and clears the param on a 404 (other errors toast instead), and the notice now only resets when a new event id is actually requested; `EventSheet` dropped its dead `notice` prop and "Event not found" fallback title; the export's end-of-day boundary now advances the calendar date (`setDate(d + 1)`) instead of adding a fixed 24-hour offset, so it stays correct across a DST transition.
- A DNS provider error could echo a write-only secret back out (raw or URL-query-escaped) through `POST .../dns-credentials/{id}/test`'s response, the issuance worker's attempt log/`lastError`, or the audit log; every such error is now scrubbed (`challenge.Scrub`) before it leaves the provider wrapper, `Build`, or the test endpoint. The test endpoint no longer relies on context cancellation to bound a call lego's own interface can't accept a context for: it now races the call against a timer in a goroutine, answers `{ok:false, error:"timed out"}` promptly, and lets cleanup keep running in the background; it's also gated by a 2-slot semaphore (503 + `Retry-After` beyond that). Config keys ending `_FILE`/`_PATH` (schema `serverPath: true`) are now rejected with 422, since they name a path on the server's own filesystem that the API cannot accept from a caller.
- `challenge.Scrub` redacted config values in cfg's random map iteration order with no length floor, so a short unrelated value (a poll interval, a TTL) could land inside a longer secret first and split it into leftover fragments instead of one clean redaction — reproduced in the majority of runs against a crafted overlap. It now builds the replacement list once, longest value first (ties broken by field name) regardless of map order, always redacts a field the provider schema marks `secret: true` no matter how short, and only redacts a non-secret value at 4+ characters; each value is also matched in its `url.PathEscape`'d and JSON-string-escaped forms, not just raw and `url.QueryEscape`'d. `Build` now also refuses a `serverPath` value (not just `SplitConfig`), so a credential stored before that check existed still can't be built. The test endpoint's concurrency slot is now released inside the background goroutine once the provider call actually finishes, not when the handler returns on timeout, so a burst of timed-out callers can't pile up unbounded in-flight provider calls; its audit action is `dns_credential.test`, matching the others. `transip` (whose only lego credential input is a private-key file) is now marked unsupported and rejected with 422 until file-backed credentials arrive in Phase 5, rather than silently accepted and always failing at issuance time; `oraclecloud` gained its previously-undocumented inline `OCI_PRIVKEY` field (lego already reads it via `env.Get`), making it usable at all.
- Phase 1B final-review fix wave: an operator changing a certificate's names while an issuance attempt was in flight could have the edit silently overwritten — `MarkCertificateIssued` now compares the names actually issued against the row's current names in the same query and keeps `next_renew_at` due now instead of the normal renewal date when they differ. `internal/challenge/router.go`'s `PreCheck` now enforces a per-name propagation budget independent of `Router.Timeout`'s single order-wide value, so a `dns-01` name sharing a certificate with a long `manual-dns` wait is no longer polled by lego for just as long as that wait; a CNAME `cnameAliasZone` mismatch now fails the same fast way a manual-dns timeout already did. The built-in `propagationSeconds` default is now unset (provider default) instead of a fixed 120s, so a DNS credential's own `*_PROPAGATION_TIMEOUT` config can take effect. Updating a DNS credential's config now rejects (422) changing a public (connection) setting while leaving a secret `__unchanged__`, closing a path where a stored secret could be silently repointed at a new endpoint; the audit event lists which public keys changed. The issuance worker's panic-recovery path now applies the normal failure backoff instead of only recording the attempt; its in-flight timeline saves during the final commit no longer risk deadlocking the connection pool, and every save now has a 5s bound. `UpdateCA` rejects (409) a `directoryUrl` change while an ACME account is still registered against it. `hyperone` (file-only passport) is now marked unsupported like `transip`; `INFOBLOX_CA_CERTIFICATE` is now marked `serverPath`. The e2e compose build now tags its image separately from the dev image, so a dev `up` can never run the e2e-only provider.
- Web UI shell, fix round 1: the mobile drawer now also closes on any route change (not just a sidebar link's own click handler) and when the viewport widens past the drawer breakpoint, so an org switch, a `g o`/`g c` shortcut, or browser back/forward no longer leaves it open. Global shortcuts no longer fire while focus is inside an open dialog, sheet, popover, or menu, or during IME composition, and Ctrl/Cmd-K only calls `preventDefault` once a command-palette handler is registered. Sidebar active-item highlighting now uses a segment-boundary-aware match instead of a raw prefix check, so "/o/acme/certificates-foo" no longer lights up Certificates and every `/settings/:section` correctly lights up Settings. The org switcher's accessible name now includes the visible org name. An account with no organizations now sees org-scoped nav items disabled with a tooltip and lands on a one-sentence, one-button empty state instead of a broken `/o//overview` link or a crash.
- Web UI certificates list, fix round 1: applying a saved view, going back/forward, or clearing the search chip no longer gets silently reverted 250ms later by a stale debounce. A failed list fetch now shows Retry instead of an empty state, and the first load shows real loading rows (or card skeletons on a phone) instead of a bare paragraph. Bulk renew and delete now keep exactly the certificates that failed selected and name up to 5 of them in a toast, instead of clearing every selected row regardless of outcome; a bulk delete that fails entirely leaves the confirm dialog open with its error instead of closing as if it had succeeded. Also: the status filter has its own "Revoked" segment, the selected-row tint no longer stops at the sticky Name column, the bulk action bar is hidden on a phone, and the delete confirmation title is pluralised correctly.
- Web UI wizard names step, fix round 1: the client's IP check now matches the server's `net.ParseIP` exactly, so an out-of-range or malformed address (a bad octet, too few IPv6 groups, a doubled "::", an IPv6 zone id) no longer classifies as a valid IP and enables Next only to be rejected server-side; a wildcard on a registrable "private" domain like `*.github.io` is no longer wrongly marked invalid. The wildcard and IP chip markers now carry an icon and a tooltip (the IP one stating Phase 1 can't validate IP names until HTTP-01 lands) instead of a bare word. Dragging a name onto Common name now announces "Common name" to screen readers instead of a raw element id, and a disabled chip (the common name itself, or an invalid name) is no longer a focusable no-op in the tab order.
- Web UI certificate wizard, fix round 1: the edit-mode reissue notice now compares the ordered `[commonName, ...sans]` list the server actually reissues on (`internal/issuance/store_certs.go`'s `slices.Equal`, after the same lowercase/trim/dedup normalisation), not a name *set* — a common-name-only change (the set is unchanged) now correctly shows the notice, and an untouched edit no longer shows it. A 422 or 500 banner now clears on the next edit or step change, not only on the next submit attempt. `rememberFromRules` no longer runs on every edit-mode save, only create and an edit whose rules actually changed, so saving an unrelated field can no longer overwrite a credential remembered for another certificate's rule in the same zone. An edit-mode save that changed no names now lands on the certificate's Overview tab instead of Attempts, since it queued no new issuance. The summary rail and the Review step's options list now stack below `md` (was `lg`), and the names list wraps long values, so the wizard no longer overflows at 375px.
- Web UI attempts and manual DNS, fix round 1: a step whose message only appeared on a later poll (running turning failed) no longer stays permanently hidden — its visibility now tracks the current step, not just the render it first mounted on. "Copy log" on the raw log viewer, and "Copy all as zone lines" on the manual-dns card, now guard a missing or rejecting Clipboard API instead of throwing or leaving a rejection unhandled, showing the same failure state as `CopyField`. The Attempts tab now shows an error state with Retry on a failed fetch instead of the empty "No attempts yet" state. The manual-dns card now shows a fixed "records expired" message once the deadline has passed instead of a stale "add these before" line, and clears a 409 ("nothing waiting, or the records expired") once a fresh set of records actually arrives instead of leaving it above the new records indefinitely.
- Web UI certificate page, fix round 1: Overview and Settings now share one `EffectiveConfigList` (stacks to one column below `md`) and one `NameChipStatic` instead of two copies of each. The Versions table pins its Serial column so it stays visible while the rest of a row scrolls at 375px, and its empty state now offers a Renew now button. `filenameFrom` takes only the last path segment (guards a smuggled directory or `../` in a Content-Disposition filename), supports an unquoted `filename=`, and falls back to the raw value when `filename*`'s percent-encoding is malformed. Deleting a certificate from its own detail page no longer briefly flashes a 404 before navigating to the list.
- Web UI overview and command palette, fix round 1: a manual-dns TXT-records card now shows for any renewing certificate waiting on them, not only a first-issuance pending one. Renew now (Overview) and Renew `<name>` (command palette) now show a toast naming the certificate on success or failure, instead of silently succeeding or failing. The command palette lists matching certificates before actions, so Enter on a typed name navigates to it instead of running a same-named Renew action; a second Ctrl/Cmd-K now closes the palette even with its search input focused. The Overview page shows Retry on a failed certificates fetch instead of a misleading empty state, and the brushed 90-day expiry range is now a URL search param (survives reload, shareable) instead of local state. Fixed a possible unstable sort order in the needs-attention queue for two certificates with no issued version.
- Web UI Docker/Playwright, fix round 1: `web/src/lib/coverage.ts`'s `toAscii` ran every verification rule pattern and certificate name through `new URL('http://'+s+'/').hostname` for IDNA/lowercase normalisation; jsdom's URL (the unit test environment) leaves a bare `*` alone, but every real browser's WHATWG host parser percent-encodes it (`new URL('http://*/').hostname === '%2A'` in real Chromium), so in an actual browser no `*` or `*.zone` verification rule ever matched — the certificate detail page's Coverage panel wrongly showed "No matching rule" for an issued certificate, and the wizard's coverage gating would block Next for any certificate relying on a wildcard or catch-all rule. `toAscii` now special-cases a bare `*` and a leading `*.` before URL-normalising the rest, so they survive real-browser host parsing unchanged. Found by running the Playwright smoke test against the live compose stack and inspecting its own screenshots, not by the (jsdom-backed) unit suite; `coverage.test.ts` gained a regression test that stubs a Chromium-parity `URL`. The Go router's CSP header comparison in `router_test.go` now checks an exact literal string on three paths (an API route, `/api/docs/`, and an SPA route) instead of a substring/presence check, so a future weakening of the policy fails the test. `global-setup.ts` now fails fast (with `lastError`) on a `failed` certificate instead of polling to the 120s timeout, disposes its API request context in a `finally`, and throws if the configured org slug isn't found instead of silently falling back to the first org.
- Web UI final fix wave, Critical: every shadcn `ui/*.tsx` primitive that can be a Radix `asChild` child or `Slot` target (Button, Badge, and every Popover/DropdownMenu/Dialog/Sheet/Tooltip/Command/Tabs/Collapsible/Switch/Label/Input/Textarea/Table part), plus Sidebar's `TargetLink`, is now `React.forwardRef` — React 18.3.1 silently drops a ref given to a plain function component, so a Popover or DropdownMenu anchored to a Button (every Combobox, SavedViews, the certificate detail "More actions" menu) or a Tooltip anchored to the icon-rail's `TargetLink` rendered off-screen (`translate(0,-200%)`) in every real browser, invisible to the jsdom-backed unit suite. `test/setup.ts` now fails any test that logs `console.error` (no allowlist), which also caught and fixed two latent bugs the ref warnings had been masking: `CredentialSheet` nested RJSF's own `<form>` inside its own submit `<form>` (invalid HTML; `SchemaForm` now renders `tagName="div"`), and `SchemaForm.validate()` triggered RJSF's default "Form validation failed" `console.error` on every expected, already-inline-shown validation failure (now a no-op `onError`). `smoke.spec.ts` gained a real-browser regression check (opens the download sheet's version Combobox, asserts the popper's bounding box is inside the viewport) and now fails on any `Content-Security-Policy` console violation. `routeTree.gen.ts` is committed (no longer gitignored); `npm run typecheck`/`build` now run `tsr generate` first, so a stale or missing route tree can't pass either locally or in CI without the `generate` job's `git diff --exit-code` gate needing to catch it separately.
- Web UI final fix wave, Important and Minor: the certificate detail page now polls every 2s while the certificate's own `status` is `pending` or within 60s of a renew/create queued from that page (previously only while an attempt was already `outcome: 'running'`, missing the window before the worker creates the first attempt row); the header's Renew now and both tabs' empty-state Renew buttons now show a toast on failure (`renewToastHandlers`), where a failure previously surfaced nowhere; the wizard's Options step now builds each field's Global inheritance-chain entry from the settings section's `stored` document, not its built-in-filled `value`, so a field badged "Default" no longer claims an inherited "Global: EC P-256" it never actually got. `test/fixtures.ts`'s `makeCert().sans` no longer repeats the common name (matching the API's own `names[1:]`); the command palette now filters on each item's own keywords (`keywordFilter`, as every other picker) instead of cmdk's default value-based match, so its internal `cert:<id>`/`page:`/`action:`/`renew:<id>` values can no longer accidentally match a search; the Global issuance-defaults tab's inline "Fields left as Default…" sentence is now a help tooltip. `docs/configuration.md` documents the settings endpoint's `stored` field; `docs/PROGRESS.md`'s Phase 1 row now links the 1C plan, two Task 3 decision lines now say `next` (matching the actual search param) instead of `redirect`, and every 1C task row now carries a real commit hash.
- Web UI final fix wave, re-review: Sidebar's `TargetLink` forwarded a ref but still destructured only its own named props, dropping the onPointerMove/onFocus/onBlur/aria-describedby Radix's `Slot` merges onto whatever `TooltipTrigger asChild` clones — the compact icon-rail tooltips still never opened on hover or focus even after the ref fix; it now spreads every such prop through, composing `onClick` with `onNavigate` instead of overwriting it. `smoke.spec.ts`'s Content-Security-Policy check matched a literal `"Content-Security-Policy"` string that Chromium's actual console wording ("...violates the following Content Security Policy directive...") never contains, silently making the check a no-op; it now also matches on the hyphen-optional phrase and collects the browser's own `securitypolicyviolation` event (fired regardless of whether anything is logged to the console), which caught a real, previously invisible violation on every single page: zod v4 lazily probes `Function('')` to decide whether it can JIT-compile a schema, falling back gracefully where `eval` is disallowed, but the probe itself still trips `script-src 'self'` (no `unsafe-eval`, kept as-is rather than weakened) even though zod catches the result and degrades fine either way — `z.config({ jitless: true })`'s underlying global flag is now set from `theme-init.js` (the one script already guaranteed to run before any module script) so zod never attempts the probe at all. `test/setup.ts`'s `console.error` override no longer throws synchronously (React's own error-recovery paths, such as logging a caught error after an error boundary, call `console.error` from deep inside React's commit phase, and throwing from there produced cascading, misattributed failures); it now records every call and asserts the list is empty in `afterEach`, reset per test. A "renews from the Versions tab's empty state" test was inadvertently clicking the certificate header's own always-present Renew now button instead (an unscoped query resolved to it before the Versions tab's own same-named button rendered) and captured its polling baseline before the renew mutation's own cache-invalidation refetch had settled, both of which let it pass without the fix it was meant to prove; it now scopes to the visible tabpanel and lets the invalidation settle before taking its baseline. `docs/PROGRESS.md` no longer says `routeTree.gen.ts` is left out of the repository — it is committed, per the Critical commit's C2 ruling.
- Settings secret fields, fix round 1: `StoredSecretKeys` now always returns `[]` rather than `null` for a section with no stored secrets, matching the OpenAPI schema's required `string[]`. A secret property can no longer declare `pattern`, `enum`, `const`, or `format` (jsonschema v6 echoes the rejected instance value into its error text, which could leak the secret itself into a 422). `PutSectionTx` now returns the secret keys it actually changed (not "" against an unset secret, and not a value equal to the one already stored) and the `settings.update` audit event's `secretsChanged` uses that instead of the request body's field presence. `SectionSecrets`/`StoredSecretKeys` now filter the decrypted blob to the section's current schema, so a secret property removed from a schema no longer shows as stored.
- OIDC endpoints, fix round 1: the callback now redirects to `/login?error=oidc_failed` (never problem+json) on a settings/database/session-start error too, not just a provider-side failure; a disabled user's `session.login_failed` audit event now carries the user's id. Session cookies (`cf_session` and the OIDC flow's `cf_oidc`) are now `Secure` when the request arrived from a configured trusted proxy with `X-Forwarded-Proto: https`, not only over TLS or an https base URL. The OIDC callback's rate-limited (429→redirect) response now also clears the `cf_oidc` cookie. The spec no longer documents a 429 response on the callback operation (it always redirects) and lists `rate_limited` among its `/login?error=` codes.
- Users API, fix round 1: `updateUser` now re-locks and re-reads the target user (`GetUserForUpdate`, `FOR UPDATE`) after `ensureAnotherGlobalAdmin` takes its own locks, so the `user.update` audit event's `before`/`after` reflect the row's true state under a concurrent PATCH of the same user instead of a stale pre-lock read. The last-two-admins concurrency test now proves the lock directly (a second transaction's `LockGlobalAdminUsers` call is started only after the first's has already returned but before it commits, and must stay blocked past a deadline, then unblock once the first commits) rather than relying on goroutine scheduling to force an overlap, which it did not reliably do.
- Scoped API keys: bearer authentication, scope intersection with the creator's role, optional org and expiry, revocation.
- Scoped API keys, fix round 1: the creator's display name is now fetched before minting the key (not after insert); a 12-hex prefix collision now regenerates the token once and retries instead of failing the request; the `Bearer` scheme is now matched case-insensitively; `lastUsedAt`'s description now says "last authenticated use".
- Role bindings API for users, OIDC groups and API keys, org-scoped or global, with a last-admin guard; ADR 0007.
- Role bindings, fix round 1: `deleteRoleBinding` now reuses Task 8's `ensureAnotherGlobalAdmin` (locks `users`, counts only enabled admins) for a global user admin binding instead of its own `LockGlobalUserAdminBindings` query, which locked `role_bindings` rows, counted disabled admins as if they still granted authority, and never serialized with a concurrent `PATCH /users/{id}` disable. `createRoleBinding` now checks `bindings:write` up front, before the subject lookup, so a caller with no permission here gets 403 instead of a 422 that discloses whether a given user or key id exists.
- Org create, rename and delete (blocked while dependents exist) and site CRUD per org.
- Org and site CRUD, fix round 1: deleting an org is now also blocked by its sites (not just certificates, DNS credentials, ACME accounts, CAs, role bindings and active API keys); the org's own issuance-defaults row and its revoked API keys are removed with the org instead of counting as dependents. `updateSite` now looks the site up by id and org directly (`GetSite`) instead of listing every site in the org to find it.
- GET /certificates lists certificates across every readable org, for the All orgs view.
- Keyed audit chain, fix round 1: the downgrade gate in `Check` and `Rechain` is now monotonic over the rows themselves (once a hmac-sha256 row has been seen, any later sha256 row is broken), not a settings-table flag, so `Rechain` can no longer launder a forged legacy row appended after re-keying into a freshly-rewritten valid HMAC row; migration 00006's trigger now refuses to relabel a row's `hash_alg` back to `sha256` even within its narrow hash-only update allowance; `hash_alg` is now folded into the HMAC input so it cannot be swapped on a row without invalidating its hash.
- Keyed audit chain, fix round 2: `Check` and `Rechain` now also read the `audit.chain_keyed` setting flag and fail closed on any sha256 row once it is set, in addition to the monotonic per-row rule — closing the gap where an owner-access adversary bypasses the trigger and replaces the whole table with a self-consistent legacy-only chain, which the monotonic rule alone never sees (no hmac-sha256 row ever appears to trip it); `Rechain` refuses to rewrite such a chain rather than treating it as ordinary unconverted history.
- Audit API, fix round 1: `GET /audit/verify` now needs global `audit:read` (the chain it walks covers every org and every global event, so an org-scoped auditor is 403, even for their own org). `GET /audit/export` sends `Content-Type: text/csv; charset=utf-8`. A fetch error partway through the export writes a fixed, generic `#error` row (`export interrupted; see server log`) instead of the raw error text, which is logged server-side instead; every real data row starts with a numeric id, so the error row can't be mistaken for one. `auditOut` no longer 500s a whole page if one row's `details` is null or not a JSON object.
- E2E: OIDC login through dex in the compose test stack.
- 2A final fix wave, Important: `LockGlobalAdminUsers` now also locks `role_bindings` rows (`FOR UPDATE OF u, rb`, `ORDER BY u.id, rb.id`), not just `users` — under READ COMMITTED only a locked table's rows are re-checked against fresh data when a blocked caller unblocks, so a concurrent role-binding DELETE was invisible to a second guarded caller, and two guarded operations could both pass and leave zero enabled global admins. `serve` now constructs its `Auditor` with `audit.NewDisabled` (new: `Record` always returns `ErrAuditUnavailable` without touching the database) instead of `audit.New` when the KEK canary has failed at startup, so it never again writes audit rows keyed with an untrusted derived key that `Rechain`/`Check` could never later verify; readiness still reports the failure separately, and handlers already log-and-continue on a record failure. See ADR 0008.
- 2A final fix wave, Minor: `DeleteRoleBinding` and `RevokeApiKey` now return 404, not 403, when the caller is authorized to see that the row exists but not to act on it in its scope, so an unauthorized caller can no longer distinguish an existing binding/key from a nonexistent one by status code alone. `GET /auth/me` with an authenticated API-key principal now returns 403 ("session-only endpoint") instead of 401, since the endpoint's whole purpose (a session's CSRF token) doesn't apply to a key. `authn.SettingsSource.Get` no longer holds its mutex across the settings-store reload: a stale cached value is now served while at most one goroutine reloads (double-checked under a `loading` flag), and a reload error is cached for 5s (`negativeCacheTTL`) when there is nothing cached yet, instead of every caller retrying a failing store on every request. `docs/development.md` notes that `deploy/dex/config.yaml`'s redirect URIs only cover host ports 8080 and 18080. `docs/security.md`'s cookie `Secure` rule now also names the trusted-proxy `X-Forwarded-Proto: https` case, and the chain hash formula now lists the `hash_alg` label folded into the MAC input.
- 2A re-review fix: `authn.SettingsSource.Get` could resurrect pre-PUT settings as "fresh" for up to 30s if a reload in flight when `PUT /settings/authentication` called `Invalidate` finished afterward and cached its stale read; a generation counter, bumped by `Invalidate`, now makes `Get` discard and retry such a load instead of caching it, and cold-start callers now wait on one in-flight load (a `sync.Cond`) instead of racing it. `audit.Auditor.Rechain` now also refuses with `ErrAuditUnavailable` on a disabled `Auditor`, belt and braces beside `serve`'s own gate. `docs/operations.md` and ADR 0008 now correctly describe which requests fail closed on a disabled `Auditor` (certificate key/material download, `bootstrap-admin`'s own separate canary check) versus log-and-continue (most handlers), and that `GET /audit/verify` isn't gated by any of this.
- Web, single sign-on login fix round 1: `safeRedirect` (`web/src/features/auth/redirect.ts`) now matches the server's `safeNext` (`internal/api/oidc.go`) exactly — a 2048-character cap, any backslash or control character anywhere, and a path that starts `//` or `/\` before *or after* percent-decoding are all rejected to `/`, closing gaps a raw `//evil`- or `%2F%2Fevil`-shaped `next` could otherwise slip past into the single sign-on link. `authMethodsQuery` now sets `retryOnMount: false`, so a failed `beforeLoad` prefetch of `/auth/methods` can no longer trigger a second, later fetch on `LoginPage`'s own mount that flips the layout between the password form and the single sign-on button mid-visit.
- Web, Settings → Access fix round 1: the Users card row (below `md`) now shows the user's email, not just name/source/groups. The self-row tooltip text is sourced once from `help['user.self']` instead of being duplicated as a hardcoded string and a second `HelpTip` icon. Switching Access tabs now drops the `q` filter (a per-tab search term) instead of carrying it into the next tab.
- Web, Role bindings fix round 1: the list now has an org filter and a debounced, URL-synced search box (`SavedViews`, `list="bindings"`), both server- and client-side (`orgId` reaches `GET /role-bindings`, `q` filters subject name/email/group/key locally); a user subject shows its looked-up display name and email, an apikey subject its looked-up key name and raw id in mono, falling back to the raw id when the lookup misses. `BindingSheet`'s API key picker now only offers keys the caller may actually bind (`apikeys:write` at the key's own scope) and excludes expired and revoked keys. Disabled subject-type tooltips now read from `help.ts` keys instead of inline strings, and the reset effect's dependency array is complete (no more `eslint-disable`). The card layout below `md` now shows three pulsing skeleton rows while the list is loading, matching the desktop table's own skeleton.
- Web, Settings → Authentication fix round 1: the `listArray` RJSF field (`scopes`/`trustedProxies`) wrote every change to the whole form's root instead of its own field — adding a trusted proxy silently dropped `issuer`, `clientId`, and every other saved value from the PUT body; it also never labelled its input, so a screen reader and `getByLabelText` both missed it. `SecretInput`'s new Remove action now stays `""` if the field is cleared again, instead of reverting to the unchanged sentinel on the next keystroke. Saving the General section now also invalidates the auth-methods query, since its `baseUrl` drives the callback URL Authentication shows. A settings-section save that 422s and names one of the schema's own fields in its message now shows that error inline next to the field (`SchemaForm`'s new `extraErrors`, `uiSchema.ts`'s `fieldErrorFromMessage`), not just as a toast.
- Web, API keys fix round 1: **New API key**'s expiry gains a Custom segment with a date field, sending the end of that local day as an ISO instant and rejecting a past date inline instead of only offering fixed presets. `keyState`, `GLOBAL`, and `scopeLabel` moved to `web/src/lib/apiKeys.ts` so `BindingSheet` and `ApiKeysTab` no longer import from each other. A filtered-to-empty API keys list now offers a Clear filters button, the mobile card view shows pulsing skeleton rows while loading and each card's last-used time, and the 30-day expiry preset's exact ISO instant is now asserted against a pinned clock instead of just "is a string".
- Web, Orgs and sites fix round 1: the org delete dialog's consequence text contradicted the server (it claimed sites were removed with the org, when sites are actually one of the things that blocks the delete); it now names exactly what must go first, with a new `org.deleteCascade` tooltip covering what genuinely goes with the org (issuance defaults, revoked-key history), and `docs/web-ui.md`'s blocker list gained "sites". Deleting the currently active org now also redirects to `/` (after `useRefreshMe()`), instead of leaving the shell on a now-nonexistent org's routes; a `refreshMe()` failure after a successful delete is toasted rather than shown as a failed delete. `SitesSheet` now shows a loading line and an inline error for a failed sites fetch, resets its add/rename state when the open org changes, and its empty state gains a writer-only "Add a site" button that focuses the New site field.
- Web, All orgs fix round 1: the command palette no longer falls back to `me.orgs[0]` under All orgs — org is `undefined` there, so New certificate, Renew and the org-scoped page entries (Issuers…) are dropped and no request to any single org is made; Overview and Certificates stay as page entries pointing at `/o/all/...`. Card rows below `md` now show the cert's org name under All orgs. `useOrgSlugOf` and the certificate list's Org column now fall back to the raw org id, not the All orgs slug or "–", when a certificate's org isn't in `me.orgs`. The read-only banner's text moved to `lib/nav.ts`'s `ALL_ORGS_BANNER` constant.
- Web, Recent activity fix round 1: relative times in the panel now key off the query's own `dataUpdatedAt`, not `Date.now()`, so an identical-data 30 s poll refreshes an "N min/h/d ago" label instead of leaving it frozen at first render; a fetch error now shows the shared error state with Retry instead of an inline paragraph.
- Web, audit log fix round 1: the Time column is wider with extra right padding so a long mono datetime no longer abuts the Actor column; the filter bar's From/To date fields now match every other filter's aria-label-only pattern (no visible `Field` label) instead of being the only labelled pair in a bar of unlabelled ones, and sit in the same single wrapping row at the same height; the search placeholder is now a real action example (`certificate.renew`). E2E: the CSP-violation guard moved from `smoke.spec.ts` into a shared `test`/`expect` fixture in `web/e2e/auth.ts` so `oidc.spec.ts` and `audit.spec.ts` assert it too; `oidc.spec.ts` now asserts `GET /auth/me` directly (joined against the admin-API user lookup by id) instead of a loose display-name text match, deletes the role binding it created in `afterAll` so a rerun re-proves the binding itself grants the org, asserts that PUT's own response is ok, and matches the dex sign-in URL against `E2E.dexIssuer` instead of a literal copy of it; `audit.spec.ts` now drives the Action filter through the combobox itself (asserting `certificate.create` disappears once `session.login` is picked) instead of a URL query param, and the 375px layout check waits on each page's own heading instead of `networkidle`.
- Web, Phase 2B final fix wave: every remaining Phase 1 write control is now gated by `can(me, action, orgId)` (disabled with a tooltip, or hidden for the command palette) instead of being shown enabled to any signed-in caller regardless of role — Certificates list's New certificate/bulk Renew/bulk Delete, Overview's empty-state New certificate, the command palette's New certificate/Renew and org-scoped page entries the caller can't read, Issuers' Add/Edit/Delete CA (global-only `cas:write`), Register/Delete ACME account, Add/Test/Edit/Delete DNS credential, Issuance defaults' Save (global tab needs `settings:write`, org tab needs `certs:write`), the certificate Settings tab's Edit link, and the manual-DNS card's confirm button (now a `canConfirm` prop, following `CertificateHeader`'s own convention, since the card also renders standalone under test). Recent activity's actor label no longer falls back to a raw actor id for a caller without `users:read`; it now shows the audit event's own `actorName`, falling back further to `actorType`, the same fallback chain `AuditPage`'s own table already used. Added `components/PermissionTip.tsx`, a shared wrapper generalizing that disabled-with-tooltip pattern.
- Web, Phase 2B final fix wave (minor): the audit page's stray `useEffect` re-syncing `text` from `search.q` on every render (undoing the debounce's own `pushedQ` tracking) is removed; `DetailsDiff`'s Copy JSON button now guards `navigator.clipboard` the same way `CopyField` and `ManualDnsCard` already do, with a toast-free failure icon instead of an unhandled rejection; audit table rows show resource type and id on one line (muted prefix, truncated id with a title tooltip) to keep 36px rows, and the filter bar's date inputs are now the same fixed width as the comboboxes so From/To fit the first row at 1440px; UsersTab and BindingsTab's filtered-empty states gained a Clear filters button; creating or removing a role binding for the caller's own account now calls `useRefreshMe()` so gating updates immediately instead of waiting for the next background refetch; the audit page's missing-event and export-truncated notices are now `ToneChip`s with help tooltips instead of inline paragraphs; `docs/web-ui.md`'s Access section now mentions picking an API key as a binding subject.
- Agent CA list, rotation and retirement with trust bundle push; agents settings changes re-issue the listener certificate at once. `Client.agentCaId` names the agent CA that signed the client's current certificate (null until enrolled).
- End-to-end test of the agent through compose: enrolment, Traefik and layout deployment with fingerprint check, drift auto-remediation, server restart and grant removal.
- Web: command palette entries for clients, delivery and Enrol client, and a Playwright run that enrols the compose agent and sees a deployment land.
- Replaced the schema-form JSON Schema validator (`@rjsf/validator-ajv8`) with a CSP-safe pure-JS interpreter (`@cfworker/json-schema`): ajv compiled schemas via `new Function`, which the server's CSP blocks in a real browser, silently breaking every credential/settings form Save.
- Import certificates from acme.sh and certbot directories.
- End-to-end coverage for http-01, tls-alpn-01, mixed methods, PKCS#12 export and ARI.
- Certificate detail marks externally managed certificates, uploads new versions and shows the ARI window.
- Layout editor supports DER, PKCS#12 and JKS files, a stored password and extra certificates.
- Settings edit the CAA check and local rate limits.
- The import preview table's Name and Names columns overflowed into the Expires column in a real browser (a `table-fixed` column with no assigned width and a `truncate` span missing `block`, caught only by Playwright); columns now have explicit widths and truncate correctly.
- Schema for private CA kinds, server-side deploy targets and the Vault settings section.
- OpenAPI contract for private CAs, KEK rotation, Vault settings and server-side grants.
- Phase 5A batch-1 review fixes: `vault.Client.Redact` no longer drops `*APIError` (and its Status) when scrubbing a secret; `Client.Start`'s renewal loop no longer dies for good on a single Vault blip, and `Close` now cancels its in-flight call directly instead of waiting it out; an oversized Vault response is no longer retried. A nil grant `client_id` (nullable since migration 00012) returns an internal error instead of panicking. Documented the `vault` settings section in `docs/configuration.md`. `RevokeRequest.reason`, `LocalCaConfig`'s defaulted fields and `VaultPkiConfig.mount` are no longer marked `required` in the OpenAPI spec.
- Vault Transit as a KEK source and a sealed root secret for derived keys.
- KEK rotation with previous keys, a resumable rewrap job and the keys status API.
- Built-in private CA signer with root, issuing intermediate and CRL.
- Phase 5A batch-2 review fixes: a failed rewrap run now reports an honest, non-zero `remaining` (recomputed over every table) instead of the stale value the runbook would read as safe to finish rotating; `RewrapStatus`/`TableStatus` gained the schema's json field names; the eight-column integration test now checks every read path, not three of eight.
- Phase 5A batch-3 review fixes: the public CRL route's cache key now includes `crl_number`, so a revocation is visible on the next request instead of after a 10-minute wait; an imported CA's full certificate chain (not just the last certificate) is preserved and rebuilt for issuance; an import's trust bundle is always the last `importPem` certificate; a localca CA update now locks the row so a concurrent rotate or revoke can never be lost; every private-key byte slice is cleared once sealed or read.
- Phase 5A batch-3 review fixes, round 2: a purged retired key's bytes are cleared before being dropped; every sealed secret's plaintext JSON buffer is cleared after sealing or unmarshalling; a localca CA row with no stored certificate chain (written before the round-1 fix) falls back to its trust bundle instead of losing its root.
- Vault integration settings with a connection test and the Vault PKI signer.
- Phase 5A batch-4 review fixes: a certificate's `accountId` conflicting with its effective CA (including one inherited from org or global defaults, private or otherwise) is now rejected inside the create/update transaction, so a rejected certificate is never committed; the read path (GET, list, issuance) never 422s for this reason any more, only drops an incompatible account, so an existing certificate stays readable after its defaults later move its CA to a private one. The list endpoint applies the same reconciliation as GET. A Vault connection test's error message now also scrubs a stored token or secretId merged in from the section's already-saved value, not only ones sent in the test request itself.
- Client-less grants deploy certificates to server-side targets on every new version.
- TransIP and HyperOne DNS providers via file-backed credentials.
- Readiness reports Vault reachability.
- Phase 5A batch-5 review fixes: `includeKey` on a server-run deploy target now needs `keys:export` at create and update, not only at server-grant creation; a stale server-deploy job for an older certificate version can no longer overwrite a target with material from a version a newer job has already superseded; updating a layout a live server grant depends on to a non-PEM file is now refused and an allowed update redeploys that grant; server-grant audit details carry `includeKey` throughout; server-deploy failure text is redacted of Vault secrets and truncated on a valid UTF-8 boundary; DNS provider construction errors no longer leak a file-backed credential's private temp path.
- End-to-end coverage for Transit KEK rotation, private CAs, Vault PKI and Vault KV.
- Phase 5A batch-6 review fixes: `/readyz` now probes the Vault Integrations section separately from a Transit KEK, so a section Vault at another address can go `degraded` instead of being skipped entirely; the Vault e2e's KV-document check now compares the whole `fullchain.pem` value, every one of its wait loops is bounded to 60 s on its own context, and its rewrap poll stops as soon as the run is no longer running rather than waiting out the timeout on a failure; `CF_E2E_VAULT_ADDR` is overridable end to end instead of hard-coded in two places; `TestNoStubsRemain` also fails on a literal `StatusNotImplemented`.
- Phase 5A final review fix wave: `UpdateCA`/`UpdateLayout` now hold their row's lock across a kept-unchanged sealed value's read and write-back, so a concurrent KEK rewrap can no longer be lost between them; deleting a layout or deploy target a server grant depends on now correctly 409s naming it; uploading a keyless certificate version and turning a deploy target's `includeKey` on both now check server grants' own key needs, not only agent grants'; a server grant's key-bearing layout on a target without `includeKey` is now refused outright rather than merely gated on `keys:export`; a certificate's new version or rename now redeploys server grants that bundle it as an extra certificate, or that are the renamed certificate's own, respectively; `docs/dns-providers.md` documents transip/hyperone's file-backed credentials; a private CA's `preset` is now omitted instead of an empty enum value.
- Schema for notification channels, events, deliveries and external monitors; SMTP, Prometheus and notification settings; alerts permissions.
- OpenAPI contract for alerts, monitors, events, backup and SMTP test; generated Go client.
- Notification events with deduplication and retried per-channel delivery.
- Webhook, Discord, ntfy and Home Assistant notifiers.
- Phase 6A batch-1 review fixes: a notification delivery failure's error is now redacted before it ever reaches river's own job storage and logging, not just `notification_deliveries.last_error`; a transport error from the outbound HTTP client now names only the target host, never a secret-bearing path or query string; the Prometheus bearer token's 16-character minimum now applies to a fresh value only, so re-saving with the unchanged-token sentinel no longer 422s; the SMTP re-entry rule no longer blocks an unauthenticated relay from changing host or port; emitting an event now requires a dedupe key and always uses the kind's own fixed resource type.
- SMTP email notifier and a send-test endpoint.
- Notification channel management, send-test and the events list API.
- Issuance, expiry, deployment and agent events feed notifications.
- Phase 6A batch-2 review fixes: an SMTP send now aborts within its context's bound instead of only after its own (up to 60s) connection timeout; an ntfy channel with no stored token no longer needs one "re-entered" just because its server address changed; a webhook channel's `authHeader`/`signingSecret` can no longer silently carry over to a freshly changed `url`; a notification channel's `to`/email fields are now actually validated against their schema's email format.
- Prometheus metrics endpoint behind a bearer token.
- External TLS monitors with fingerprint, expiry and reachability checks.
- Encrypted pure-Go backup archive format with snapshot dump and verified, transactional restore.
- Phase 6A batch-3 review fixes: an external monitor with no expected certificate now mismatches unless the presented leaf matches some certificate's current version in the org, rather than skipping the mismatch check entirely; a monitor update no longer reverts a concurrent check's own state transition; every event scan now stays within the 90-day retention window so a still-ongoing condition can't re-emit once its original event ages out; a server deployment's stored failure text no longer carries a Vault or other target address into its event.
- `certforge backup` and `certforge restore` commands with an offline-only restore lock.
- Backup download API, scheduled backups with retention, and a backup readiness check.
- cfctl operator CLI.
- Phase 6A batch-4 review fixes: a backup archive's header now reads the sealed root secret live from its own snapshot instead of a value captured once at boot or before the CLI's own transaction, so an archive taken any time after a KEK rewrap job re-seals that row is restorable again; a failed on-demand backup now logs a server-side trace instead of leaving none; the scheduled backup job's `backup.completed`/`backup.failed` notification events, the failure audit row and the 1 hour retry backoff are now covered by tests.
- Phase 6A wiring complete: `serve.go` now wires `notify.Service`, `notify.Sources` (the issue worker's third version listener and its failure hook), `monitor.Service` and `backup.Service`'s notification emitter, and every one of their river registrations, ahead of `riverClient.Start`; `api.Deps.Notify`/`Monitors` are set, and the last Phase 6A stub file is gone.
- Ops end-to-end test: notifications, monitors, metrics, cfctl and backup/restore.
- Phase 6A batch-5 review fixes: `cfctl`'s clients no longer carry a whole-request `--timeout` — it now bounds only connecting and the wait for response headers, so `backup create` and `certs download` can no longer fail partway through an archive or bundle that legitimately takes longer than `--timeout` to stream; `docs/security.md`'s duplicated "Backup encryption" section (an ambiguous `#backup-encryption` anchor) is gone, and its URL policy text now says what `httpx.CheckHost` actually blocks (unspecified, multicast, loopback, link-local, and the fixed metadata addresses) instead of implying private-network addresses are gated by "Allow loopback and private URLs" too, which they never were.
- Phase 6A final review fix wave: deployment failure/drift scans and the agent-certificate-expiring scan now bound themselves on a timestamp that only moves with an actual state change, instead of one refreshed by every unrelated report, so a persistently failing/drifted deployment or an already-alerted agent certificate no longer re-emits once its dedupe row ages out; an on-demand backup download can no longer postpone the next scheduled backup, and the shared backup status row is now updated atomically so a scheduled run and an on-demand download can never clobber each other's writes; doc anchors GitHub's slugger never actually parsed are gone; `allowLoopbackUrls` no longer implies it gates RFC 1918 addresses; the `ApiKeyScope` enum gains the `alerts:read`/`alerts:write` scopes `internal/authz` already supported.
- Phase 6B batch-1 review fixes: removing a stored channel secret (webhook/ntfy/Home Assistant) now actually clears it — the sheet's own sentinel fill no longer turns SecretInput's deliberate `''` (Remove) back into `__unchanged__` (the stored value); the disabled Send test button now explains itself with a tooltip while the sheet is dirty, not just silently; the channels list's 50-per-org cap now counts only this org's own channels, not other orgs' `allOrgs` rows a global admin also sees here; the mobile channel card's Enabled switch can be toggled by keyboard again (its card no longer intercepts Enter/Space bubbling up from the switch and opens the sheet on top of it).
- Event log with delivery status per channel.
- Settings → Integrations configures SMTP with a test email, notification defaults and Prometheus.
- Phase 6B batch-2 review fixes: the mobile monitor card's Check now button and fingerprint copy can be used by keyboard again (its card no longer intercepts Enter/Space bubbling up from them and opens the sheet on top); a deep-linked or hand-edited event filter with a partial kind group now shows as a removable filter chip and correctly reports "No events match these filters." instead of silently filtering with no visible chip.
- Settings → Backup and keys schedules backups and downloads one on demand.
- Overview flags monitors that see the wrong certificate or cannot connect.
- Phase 6B batch-3 review fixes: the backup schedule segmented control now shows "Off"/"Daily"/"Weekly" instead of the raw enum values; the Prometheus scrape URL row now stays Off until the enabled switch is actually saved, instead of following the unsaved draft.
- Playwright covers alert channels, monitors, events, SMTP, Prometheus and backups.
- Re-saving an existing channel or settings section whose secret field carries a `minLength` (e.g. a webhook's signing secret) no longer fails client-side validation just because the untouched value is the `__unchanged__` sentinel.
- Phase 6B batch-4 review fixes: the "no monitor query in all orgs" overview test now actually catches a missing `!allOrgs` guard instead of watching a URL that view never requests; the Playwright monitor check now asserts the fingerprint the brief always required.
- Phase 6B final review fix wave: the command palette's "Settings: Back up now" no longer pulls the settings form library into every authenticated page's eager bundle; the production build now fails if it ever does again.
