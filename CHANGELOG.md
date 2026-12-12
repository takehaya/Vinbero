# Changelog

## [0.1.2](https://github.com/takehaya/Vinbero/compare/v0.1.1...v0.1.2) (2026-12-12)


### 🎉 Features

* **bench:** follow a receiver restart in rq1mupload and rq1mapwatch ([2556d39](https://github.com/takehaya/Vinbero/commit/2556d39ddf063b4dd1febd31b4b8ae50e7493889))
* **bench:** follow a receiver restart in rq1mupload and rq1mapwatch ([153aa54](https://github.com/takehaya/Vinbero/commit/153aa54cab6026c722b978e4f17a9fde4525f254))
* **bgp:** advertise a VRF bound to a claimed behavior with the plugin's SID ([a9b084c](https://github.com/takehaya/Vinbero/commit/a9b084c086dd7a26dbdd57e9a3f8fb072ddd67c5))
* **bgp:** advertise a VRF bound to a claimed behavior with the plugin's SID ([e83545e](https://github.com/takehaya/Vinbero/commit/e83545e23b82211701e6ff9f5d1da92b66816068))
* **bgp:** enable graceful restart for configured opaque families ([240caac](https://github.com/takehaya/Vinbero/commit/240caacd4f970c4312acb1aca0c0a6ba8886cff6))
* **bgp:** enable graceful restart for configured opaque families ([49180cb](https://github.com/takehaya/Vinbero/commit/49180cbf4f50a834fc431aedc57c636f8ebc49d3))
* **bpf:** do not show a held SID address as a SID ([cda5866](https://github.com/takehaya/Vinbero/commit/cda586628c595649dbc6cc598674511fd2158603))
* **bpf:** drop packets to a held SID address ([8dc00df](https://github.com/takehaya/Vinbero/commit/8dc00df27c2299fd379eaa31255be2e55d283310))
* **bpf:** keep each SID's identity and hold removed SIDs when a hold time is set ([277d2b6](https://github.com/takehaya/Vinbero/commit/277d2b6d99c32e113978448c9944e3e5ed406e11))
* **bpf:** keep each SID's identity and hold removed SIDs when a hold time is set ([b40ad00](https://github.com/takehaya/Vinbero/commit/b40ad003614302aadaea2b3d1cff83e2a4ac2b01))
* **bpf:** tell what the holds decide before an install, and stamp rowless SIDs ([fe0d81a](https://github.com/takehaya/Vinbero/commit/fe0d81a60189072bd09eaab77ebdb3eade718673))
* **cplane:** accept headend declarations per group ([fd67352](https://github.com/takehaya/Vinbero/commit/fd67352a963875746d9a3cf1255100d2ee8f479f))
* **cplane:** accept headend declarations per group ([66c65c6](https://github.com/takehaya/Vinbero/commit/66c65c613079f283d8da6265fb828110f18a6b31))
* **cplane:** adopt a group-declaring plugin's headends at a restart instead of flushing them ([dcedfcd](https://github.com/takehaya/Vinbero/commit/dcedfcd1e3c350d61b046f4adacb9e29c079c49d))
* **cplane:** adopt a group-declaring plugin's headends at a restart instead of flushing them ([e3a71a6](https://github.com/takehaya/Vinbero/commit/e3a71a6588ba3aa99a829ba1510115d5b6878d77))
* **cplane:** adopt in-scope local SIDs across restart for group-declaring plugins ([7d0397f](https://github.com/takehaya/Vinbero/commit/7d0397fc99290937b49002b074c3060fe58aaff1))
* **cplane:** adopt in-scope local SIDs across restart for group-declaring plugins ([d0d98e6](https://github.com/takehaya/Vinbero/commit/d0d98e6a287227a6887a714487bf6723f69d8f21))
* **cplane:** change a local SID's aux and slot in place without dropping traffic ([9c00f60](https://github.com/takehaya/Vinbero/commit/9c00f60bed7ceda6d851b2bce401b7967f40a142))
* **cplane:** change a local SID's aux and slot in place without dropping traffic ([eefe690](https://github.com/takehaya/Vinbero/commit/eefe690092303b47abd720365e456edf3d31f0f6))
* **cplane:** declare headends per group and repair a declaration the host did not take ([9920cec](https://github.com/takehaya/Vinbero/commit/9920ceca45efee26243ab1db1eb2703c640cc42e))
* **cplane:** declare headends per group and repair a declaration the host did not take ([74f59d3](https://github.com/takehaya/Vinbero/commit/74f59d3bce2a7da1cd39c92e07130d2e8c625b93))
* **cplane:** handle control-plane plugin input loss per keyed group ([1b920cc](https://github.com/takehaya/Vinbero/commit/1b920cc1f15c08da87092298bc7f77f96d6a1530))
* **cplane:** handle control-plane plugin input loss per keyed group ([181576f](https://github.com/takehaya/Vinbero/commit/181576f9f1e26430d2a95e6e84ee875091066285))
* **cplane:** keep a keyed group only while its sources are live ([63d7e35](https://github.com/takehaya/Vinbero/commit/63d7e355490136a4f66d743ae923c688a1809e95))
* **cplane:** keep a keyed group only while its sources are live ([4c96c87](https://github.com/takehaya/Vinbero/commit/4c96c87d3824c3a4ba8e7e6b9c61bb6f7b837d0d))
* **cplane:** keep plugin SIDs off addresses held for others ([4cc047e](https://github.com/takehaya/Vinbero/commit/4cc047e9a4db4201a27e7b799a5c507b8c403f9a))
* **cplane:** keep plugin SIDs off held addresses and give them back to their plugin ([b9e95ec](https://github.com/takehaya/Vinbero/commit/b9e95ec47be8d2aad87c037677dcfafc8f7f97f1))
* **cplane:** remove the state of a stopped plugin with an input policy ([b9fcce5](https://github.com/takehaya/Vinbero/commit/b9fcce517ceae2a3619e8b3f40cd4bbb355f7997))
* **cplane:** remove the state of a stopped plugin with an input policy ([8b6e55f](https://github.com/takehaya/Vinbero/commit/8b6e55fb3d31c8cdc665252f5ac30a95d35da16d))
* **cplane:** run the custom-behavior controller under an input policy ([737c4e5](https://github.com/takehaya/Vinbero/commit/737c4e5b9b0adcb09837be393ddf3f6e94e56a72))
* **cplane:** run the custom-behavior controller under an input policy ([4701564](https://github.com/takehaya/Vinbero/commit/4701564c36195e78229ea730642a33770eed7212))
* **cplane:** support incremental groups and dual-arg grace in opaque-session example ([fbd2f6b](https://github.com/takehaya/Vinbero/commit/fbd2f6b484ac6e230107a0e15ca04da1515a790f))
* **cplane:** support incremental groups and dual-arg grace in opaque-session example ([b73235b](https://github.com/takehaya/Vinbero/commit/b73235bc3c3e4be0bfe1668e606acf421f12474c))
* **cplane:** track where a generation stands in its registration ([92a07c6](https://github.com/takehaya/Vinbero/commit/92a07c6fd138cf4bbe37e24f9f4804226329a2e7))
* **examples:** add bidirectional custom BGP opaque-family and parameterized SID example ([8fdd45d](https://github.com/takehaya/Vinbero/commit/8fdd45dcae0e07e4b1886e3acc176eda360003ac))
* **examples:** add bidirectional custom BGP opaque-family and parameterized SID example ([cfbcceb](https://github.com/takehaya/Vinbero/commit/cfbccebd91c6d86ed12cc4c18683190948b60986))
* **headend:** apply composition headends as deltas through a group store ([3487015](https://github.com/takehaya/Vinbero/commit/3487015ef918575aced472ceb58eabd60f5cefa3))
* **headend:** apply composition headends as deltas through a group store ([a41ecb4](https://github.com/takehaya/Vinbero/commit/a41ecb4614789b36cabb8a60f566a911f81fcc24))
* **locator:** reserve a SID around the addresses a check refuses ([cbf4ec3](https://github.com/takehaya/Vinbero/commit/cbf4ec36987a6e59854f8ceefc31122f558127d2))
* **server:** load registered XDP plugins again when the daemon starts ([588f96f](https://github.com/takehaya/Vinbero/commit/588f96f109892bc820177acfa6abcfe347a390c0))
* **server:** load registered XDP plugins again when the daemon starts ([6ebad23](https://github.com/takehaya/Vinbero/commit/6ebad23204ad23458bdb3334c263e38622da025d))
* **server:** warn when a new local SID takes packets from VRF member ports ([6e63b92](https://github.com/takehaya/Vinbero/commit/6e63b92f8b0a26f4cf9d250380b2e50597401989))
* **sid:** add the SID hold time setting, off by default ([8233edb](https://github.com/takehaya/Vinbero/commit/8233edb321ff5b5db38e3107731c1e312c168cdc))
* **sid:** do not hand out an address held or in use for another identity ([6a133e7](https://github.com/takehaya/Vinbero/commit/6a133e7d570ceb39a3598b15a5d7d1ed8c934187))
* **sid:** drop packets to held SID addresses and keep allocation off them ([f07d157](https://github.com/takehaya/Vinbero/commit/f07d1574e89bb88d7b1523570117376fb959065f))
* **sid:** list and release held SID addresses ([91ff1b9](https://github.com/takehaya/Vinbero/commit/91ff1b9afcb90f008b291600778890b239933b49))
* **sid:** list and release held SID addresses ([bde510c](https://github.com/takehaya/Vinbero/commit/bde510ccbfd5644ab20bc76bcc5ba7e3b6721f9e))
* **sid:** name a VRF in a SID identity by its object, not its name ([39d0bcb](https://github.com/takehaya/Vinbero/commit/39d0bcb4a3b963145d2122000ba2fc2f996c7abd))
* **vinberod:** warn about a passive neighbor under graceful restart ([e8a0fc3](https://github.com/takehaya/Vinbero/commit/e8a0fc3f7f48d37f605313ac5e2f6b06aeda490e))
* **vinberod:** warn about a passive neighbor under graceful restart ([6501246](https://github.com/takehaya/Vinbero/commit/650124697f7aa5d2e64728ed1ec83082ae68a4e2))
* **vrf:** keep the l3mdev rule for a VRF with ACs unless it opts out ([5afe796](https://github.com/takehaya/Vinbero/commit/5afe79655112fe66b75e74dd5644f08f1accc1cc))
* **vrf:** keep the l3mdev rule for a VRF with ACs unless it opts out ([d1248e2](https://github.com/takehaya/Vinbero/commit/d1248e2ccaf89ac2ee1f5ab266d16164923d2290))
* **vrf:** name an open VRF's member ports whose packets local SIDs take ([e262fe8](https://github.com/takehaya/Vinbero/commit/e262fe8d41114ddacf2c21a59e7d223191c7defa))
* **vrf:** name the opt-out in the log line of an added l3mdev rule ([f8c69a4](https://github.com/takehaya/Vinbero/commit/f8c69a4b85d4ebb1a926468ce1c40ed296edfe08))
* **vrf:** warn about VRF member ports whose packets local SIDs take ([ee3dbb4](https://github.com/takehaya/Vinbero/commit/ee3dbb4f984a0b1e731040b3c53e356bda6af75d))
* **vrf:** warn when a VRF's device is not found by name but sits renamed ([239b783](https://github.com/takehaya/Vinbero/commit/239b78321ca5113b2bdf749cd813b294c0e2226e))


### 🐛 Bug Fixes

* **bpf:** bound the reduced SRH segment index in the register that indexes ([f0f8781](https://github.com/takehaya/Vinbero/commit/f0f8781b6511e280062085aaa52f4a57d8935ad4))
* **bpf:** check a covering hold first and keep the old identity rows pinned ([d644b2f](https://github.com/takehaya/Vinbero/commit/d644b2fb65d46138fdfe5fad4437d9333772bb0e))
* **bpf:** check the aux of each builtin entry instead of an empty owner map ([3330bfc](https://github.com/takehaya/Vinbero/commit/3330bfcf6879924f8b6fc223213342260cf67d4a))
* **bpf:** delete a row a crash left before the next SID create at its key ([da1b49e](https://github.com/takehaya/Vinbero/commit/da1b49e0de4d3a4b3a5a2db29d879adc9f865553))
* **bpf:** drop only the held marker, not every action-0 entry ([89fa351](https://github.com/takehaya/Vinbero/commit/89fa3515d2e592a47a1fba8ca7473ded80fe6a18))
* **bpf:** forget a hold before deleting its identity row again ([5f0cd4f](https://github.com/takehaya/Vinbero/commit/5f0cd4fb8a88c3e235db4195005596494eeed29d))
* **bpf:** free an aux index only after reading the entry at its key ([2a2a463](https://github.com/takehaya/Vinbero/commit/2a2a463999416bd56d9e9811098dfe3bcd6baf02))
* **bpf:** hand decapsulated packets with an unresolved next hop to the kernel ([fbfa156](https://github.com/takehaya/Vinbero/commit/fbfa1560ee62bbfd64579bc3290246bb7f28abf9))
* **bpf:** hand decapsulated packets with an unresolved next hop to the kernel ([3cb7a4a](https://github.com/takehaya/Vinbero/commit/3cb7a4acdd0d8ba88cacc62779689052b60082f0))
* **bpf:** keep a FIB-mode service proxy closed except for an unresolved neighbour ([84f457e](https://github.com/takehaya/Vinbero/commit/84f457e362eb537caed29a6e9d228e7c6ffeaaf0))
* **bpf:** keep SID ownership and holds right across crashes and start ([355033e](https://github.com/takehaya/Vinbero/commit/355033eea6c40065ef28f90a09beaba2878ebf6d))
* **bpf:** keep the BUM copy probe off the main thread and return its thread ([dda062a](https://github.com/takehaya/Vinbero/commit/dda062ab1f0ae2d94df7a789dcb4c1a9eef1f1f0))
* **bpf:** keep the BUM copy probe off the main thread and return its thread ([922c1cb](https://github.com/takehaya/Vinbero/commit/922c1cb730ae5122d98c726f3e4445f0a027e404))
* **bpf:** look a packet up in its VRF's table only when the SID is bound to a VRF device ([eb150b0](https://github.com/takehaya/Vinbero/commit/eb150b03b03d4513521e0d57a2e2da17fdc0729b))
* **bpf:** look a packet up on a VRF device in that VRF's table only ([896c5d7](https://github.com/takehaya/Vinbero/commit/896c5d7df4ae522194a435a06bdf491657196fba))
* **bpf:** migrate undersized control-only pinned owner maps on startup ([1c8d3e4](https://github.com/takehaya/Vinbero/commit/1c8d3e462851583ff19d208ff35758702be9ca54))
* **bpf:** read the entry before freeing an aux index whose write failed ([5a0f2e8](https://github.com/takehaya/Vinbero/commit/5a0f2e8e002aa90377b9247759464b63905b4f52))
* **bpf:** refuse to start when the owners of pinned aux indices are lost ([b4671e9](https://github.com/takehaya/Vinbero/commit/b4671e9eb359879663dec63e595b833059039805))
* **bpf:** refuse to start when the owners of pinned aux indices are lost ([4df56e7](https://github.com/takehaya/Vinbero/commit/4df56e7b421f15a3cd2d5d6f272d15e0f0777726))
* **bpf:** report HeadendL2 ESI lookup failures instead of treating them as missing ([10e1928](https://github.com/takehaya/Vinbero/commit/10e1928fc776dfbfd9db9cae316fcefadf2a8464))
* **bpf:** report HeadendL2 ESI lookup failures instead of treating them as missing ([f44e6e9](https://github.com/takehaya/Vinbero/commit/f44e6e96564d2e7572fadb99279ecdc2652d1f66))
* **bpf:** resize paired owner and side maps with entry capacities ([a667f8c](https://github.com/takehaya/Vinbero/commit/a667f8cae6dd7c4d4079727d91e0dc5eb0ff25c1))
* **bpf:** resize paired owner and side maps with entry capacities ([9d8039d](https://github.com/takehaya/Vinbero/commit/9d8039d91a15c3a30c0161e290743f381ff5a749))
* **bpf:** retry the end of a hold whose identity row was not deleted ([d89840e](https://github.com/takehaya/Vinbero/commit/d89840eccf4b713889a6f1c8f7f8374e4612fc99))
* **bpf:** use the direct lookup only on a device known to be a VRF ([bfb6e74](https://github.com/takehaya/Vinbero/commit/bfb6e7424ba1ba5824a90cc50383602dfcd58207))
* **bum:** look a tenant AC's BUM outer header up in main, as unicast encap does ([fd5abe5](https://github.com/takehaya/Vinbero/commit/fd5abe5292616533c608de572dabd5ccc0d2eb4e))
* **bum:** look a tenant AC's BUM outer header up in main, as unicast encap does ([8da02c3](https://github.com/takehaya/Vinbero/commit/8da02c39230b3a26543bc965bfab4af1dc0a8eb7))
* **bum:** rebuild the devmaps when an AC's VRF changes, and probe each VRF of a device ([a5bf8ed](https://github.com/takehaya/Vinbero/commit/a5bf8ed4a7a2a8e060eb57158b768ce50efdcde9))
* **cli:** fail cleanly when a get reply carries no entry ([5a34821](https://github.com/takehaya/Vinbero/commit/5a348218b55abf5b1d580b3844c1157d2641f726))
* **cli:** fail cleanly when a get reply carries no entry ([f3eed4b](https://github.com/takehaya/Vinbero/commit/f3eed4bb0c01df73c94607a0f0cc24f6aaab77e7))
* **cli:** fail cleanly when an es df reply carries no entry ([b53c2c4](https://github.com/takehaya/Vinbero/commit/b53c2c4866fe5f45d44902824441dcd4dda4a5ba))
* **cli:** fail cleanly when an es df reply carries no entry ([a8d5884](https://github.com/takehaya/Vinbero/commit/a8d588484848feb761e71eeec0c4cfa4341a437c))
* **cli:** list every capability the daemon accepts in the register help ([b41168b](https://github.com/takehaya/Vinbero/commit/b41168bade85e08f02aa846aa496ab26533b4973))
* **cli:** list every capability the daemon accepts in the register help ([0c85646](https://github.com/takehaya/Vinbero/commit/0c856466b33ee3ddd1eed13f88a5fd003aa57b22))
* **cli:** report refused deletes and fix the vt delete message ([c825def](https://github.com/takehaya/Vinbero/commit/c825def89c146b653e4cb62be014719dc1839a6f))
* **cli:** report refused deletes and fix the vt delete message ([4048003](https://github.com/takehaya/Vinbero/commit/4048003c11588a7dd8ef787867a9e4f9e30af81b))
* **cni:** set explicit host veth MAC at creation so udev MACAddressPolicy preserves it ([87c27b2](https://github.com/takehaya/Vinbero/commit/87c27b2ee9a509c5183afdf3fc60738f7d52a3c0))
* **cni:** set explicit host veth MAC at creation so udev MACAddressPolicy preserves it ([98cc147](https://github.com/takehaya/Vinbero/commit/98cc1479555a44de4b821162be3fe0efb5842e1d))
* **cni:** treat a host veth that goes during DEL as gone ([c6e9558](https://github.com/takehaya/Vinbero/commit/c6e95581fce61f8c898b2e920a25118835919ae0))
* **cni:** treat a host veth that goes during DEL as gone ([0981ff1](https://github.com/takehaya/Vinbero/commit/0981ff1fa996b87ba6283691c3e083fecce34ba1))
* **cni:** treat a veth that goes during ADD's own cleanup as gone ([1d30620](https://github.com/takehaya/Vinbero/commit/1d3062014e7189bd773000c3845f045ec569df01))
* **cni:** treat a veth that goes during ADD's own cleanup as gone ([4e5bf4b](https://github.com/takehaya/Vinbero/commit/4e5bf4bb5e45bfc16f304c3a491cd14f4024b864))
* **cni:** turn off TX checksum offload on the pod interface ([2b2042c](https://github.com/takehaya/Vinbero/commit/2b2042caa81d582121f75c6dd58cb33908bbdf2a))
* **cni:** turn off TX checksum offload on the pod interface ([e826e9d](https://github.com/takehaya/Vinbero/commit/e826e9d07058358f3f02dba441589dbb7b0570fa))
* **cni:** wait for expected frame count in virtio egress test and dial per family ([0ded3f9](https://github.com/takehaya/Vinbero/commit/0ded3f9520cd4664ce5dd3c51b3e4e945a7db605))
* **cni:** wait for expected frame count in virtio egress test and dial per family ([029156e](https://github.com/takehaya/Vinbero/commit/029156ef53922b3f5ba096273233be7e734b099f))
* **cplane:** apply a death recorded during a handover on every way it ends ([8597909](https://github.com/takehaya/Vinbero/commit/85979091d384f812e164bcbe13e1f67b54c4a372))
* **cplane:** check input cleanup state under opMu before releasing unadopted SIDs ([473307b](https://github.com/takehaya/Vinbero/commit/473307ba604922432edfa8ccdba4db9335a3da8e))
* **cplane:** check the holds before a plugin SID is installed again at its prefix ([77f5247](https://github.com/takehaya/Vinbero/commit/77f5247e6f7e456118950c1d37a8c918b536a07e))
* **cplane:** clear inputFault on BeginInstance and preserve first lossAt on unrecovered drops ([0cd0807](https://github.com/takehaya/Vinbero/commit/0cd080729f49ee3f9578eeb9a4063346b1bbc318))
* **cplane:** condemn a group by what its sources went through since its check ([2bcba7d](https://github.com/takehaya/Vinbero/commit/2bcba7d77bbbab24a66a0f3f0438a620cf6107b3))
* **cplane:** condemn a group indexed after its source left, and route late events to the successor ([15c6f97](https://github.com/takehaya/Vinbero/commit/15c6f9702488ae285f5e3b317c657d7b70041b27))
* **cplane:** count an event for a path of unknown contexts as taking it out ([6410ff3](https://github.com/takehaya/Vinbero/commit/6410ff3184d01d3155d395ccd6481cc4ce311b60))
* **cplane:** drop a plugin's shown groups refusal on any successful unregister ([362f652](https://github.com/takehaya/Vinbero/commit/362f652052ae978785f6145806a37c322635f6d0))
* **cplane:** eliminate sweeper and snapshot retry races in input-loss tests ([cb13563](https://github.com/takehaya/Vinbero/commit/cb1356351423e0982f8b8c2f03cdedc0df30af14))
* **cplane:** eliminate sweeper and snapshot retry races in input-loss tests ([ce4f699](https://github.com/takehaya/Vinbero/commit/ce4f6990b5078ecd7b190e99d62ecea3435b6254))
* **cplane:** end a registration's window once, and finish a predecessor teardown that panicked ([b68a735](https://github.com/takehaya/Vinbero/commit/b68a7353cf58889838d122a806aaaf89e9853874))
* **cplane:** end a shown groups refusal only for the name's current instance ([b322767](https://github.com/takehaya/Vinbero/commit/b322767ca312f31db5d50e16e7ab8568e4337286))
* **cplane:** end each groups state in one place ([cba1003](https://github.com/takehaya/Vinbero/commit/cba1003936c2abb7f3299cd6990982ca5a52fb1b))
* **cplane:** end the shown groups refusal with an unrestored plugin's flush ([6aa9a08](https://github.com/takehaya/Vinbero/commit/6aa9a082a639f9d5ff25ad96ea55da700383810d))
* **cplane:** escalate mid-restart replacement traps and index loss condemnations by group key ([902568b](https://github.com/takehaya/Vinbero/commit/902568b5417108637ca847b4b9c92bac33495161))
* **cplane:** fall back to per-family ApplySet when sparing delta fails ([ba11459](https://github.com/takehaya/Vinbero/commit/ba11459f452c00867415213a7e8722c6d4ba54ae))
* **cplane:** flush at a handover whose condemned group could not be removed ([026789b](https://github.com/takehaya/Vinbero/commit/026789bf10cfef2bb8750df35b1a252d8f1d7b04))
* **cplane:** follow a binding edit only through the holder, and stop the predecessor on a registration that panics ([b0ba4f0](https://github.com/takehaya/Vinbero/commit/b0ba4f04f040186ac50e4aede7160950ebbf915b))
* **cplane:** hand a shown refusal over with the groups, and end the groups states where they end ([74e14be](https://github.com/takehaya/Vinbero/commit/74e14bea19f3fc57334a87176a1eb0245fdc4503))
* **cplane:** hand a source tracker's paths to the successor ([fb99ed7](https://github.com/takehaya/Vinbero/commit/fb99ed7010090a7d5244646faf9a7f0e649d1883))
* **cplane:** hold unadopted local SIDs while input cleanup is pending ([db603ee](https://github.com/takehaya/Vinbero/commit/db603eeca1ffaf7400aabd2207a92061f1cead86))
* **cplane:** join only handed-over entries, keep group state through retire ([c08dc3b](https://github.com/takehaya/Vinbero/commit/c08dc3bc6457443cb64bddcdae748658e76cccf7))
* **cplane:** keep a restart decision made during adoption, refuse an unsound record, read the bound under the apply lock ([6ec9f4d](https://github.com/takehaya/Vinbero/commit/6ec9f4d4c5f5b882007f0497b70f76a62462d7c4))
* **cplane:** keep group declarations safe across epochs, handoffs and flushes ([b6f4140](https://github.com/takehaya/Vinbero/commit/b6f4140317ee3f68c930a327af7de59c8ea836a2))
* **cplane:** keep plugin SIDs in place across a daemon restart ([c51879e](https://github.com/takehaya/Vinbero/commit/c51879e66b2180af67d646fb2e80e9ac24069598))
* **cplane:** keep plugin SIDs in place across a daemon restart ([76bae8d](https://github.com/takehaya/Vinbero/commit/76bae8d36d09e55c7c38ce04b990bba42e7b1eb1))
* **cplane:** keep the groups states through a failed flush and time the quiet minute from the repair ([d4da43d](https://github.com/takehaya/Vinbero/commit/d4da43df53b9e9b3af8dd4ba9b3047dbccaef785))
* **cplane:** keep the shown groups refusal per plugin name ([22adaea](https://github.com/takehaya/Vinbero/commit/22adaea62f5534ff5103ee4bc8c8cdd6bb44e453))
* **cplane:** keep the shown groups refusal per plugin name ([d38c4b0](https://github.com/takehaya/Vinbero/commit/d38c4b07d7ef46c6120f63cdce84ab8d95cf889e))
* **cplane:** let a local SID transaction carry what the plugin holds ([43f8951](https://github.com/takehaya/Vinbero/commit/43f8951908ada7e08a2892f902271016e57241fc))
* **cplane:** make a withdrawal's condemnations due after its delivery returns ([754dd05](https://github.com/takehaya/Vinbero/commit/754dd0523ae355e69c28c8d1f04581da89024c6f))
* **cplane:** make the handed-over headends what the inherited groups record ([914fd25](https://github.com/takehaya/Vinbero/commit/914fd259362f9313e6a3fbd01d489189c26d55f1))
* **cplane:** mark a plugin dead after its fence, and match bare owner records at the handover ([60b40ba](https://github.com/takehaya/Vinbero/commit/60b40ba0b292439e8a96cb837718dab5a1cddb8a))
* **cplane:** preserve recovery replay across pending-cleanup restart and guard SID release against strict promotion ([344fb76](https://github.com/takehaya/Vinbero/commit/344fb76369f4a9e48853b1e7a5a16c92724b09d6))
* **cplane:** preserve strict-escalation SID ordering and continue ReleaseUnadopted past errors ([7aa0498](https://github.com/takehaya/Vinbero/commit/7aa04983106dd16e46f8f664aef4f965c4d76f7e))
* **cplane:** record equal-value drops for divergence and keep T_stale grace on late-indexed attribute loss ([83abf87](https://github.com/takehaya/Vinbero/commit/83abf87029fe746a36c524a811895297aba15ae3))
* **cplane:** refuse a local SID redeclaration that changes its decap VRF ([d8ed6bc](https://github.com/takehaya/Vinbero/commit/d8ed6bc1e81fa84504610d85f81f876efe8e6bf6))
* **cplane:** refuse a local SID redeclaration that changes its decap VRF ([0e4b7c1](https://github.com/takehaya/Vinbero/commit/0e4b7c1e2ec216e23ea5ecaf9b4572fbf7d2ce85))
* **cplane:** refuse a plugin SID's reinstall while its decap VRF does not resolve ([fb149ac](https://github.com/takehaya/Vinbero/commit/fb149acf1fbf92c9b018e3b43492937740f402a0))
* **cplane:** refuse only growth under a lowered local SID quota ([5938b49](https://github.com/takehaya/Vinbero/commit/5938b49abce3a0472e24063171b464b8874c4559))
* **cplane:** refuse only growth under a lowered local SID quota ([f635617](https://github.com/takehaya/Vinbero/commit/f635617ada81677c257930d03e0716f75b6ffb6d))
* **cplane:** refuse the ipv4_unicast family for plugins ([d3772ff](https://github.com/takehaya/Vinbero/commit/d3772ffb0f7c1bec54243158225ea79529bf89a9))
* **cplane:** release the apply lock when a condemned-group removal panics ([cd8c5ef](https://github.com/takehaya/Vinbero/commit/cd8c5ef8af1ed159cc256b3c9df2cb5fe39d7ae2))
* **cplane:** report a source tracker over its bound from the sweeper ([1d2bb27](https://github.com/takehaya/Vinbero/commit/1d2bb27a3ec4470fe2b8834b3360c8525d7d8bc7))
* **cplane:** retain per-generation loss deadlines, coalesce loss condemnations, and clear unshown equalDrop on publish ([e8b5c29](https://github.com/takehaya/Vinbero/commit/e8b5c295d405de0dc2f745de8fa9b6bb46067f69))
* **cplane:** retry every restored plugin on each pass of the start wait ([8ae1703](https://github.com/takehaya/Vinbero/commit/8ae17039d13638d6cfe830318f14efc78b9c2e62))
* **cplane:** retry held declarations while the start waits for restored plugins ([7e43c3f](https://github.com/takehaya/Vinbero/commit/7e43c3f4527093d9e0d98ef8e13aea841578689d))
* **cplane:** run one condemned-group sweep at a time ([b70c38a](https://github.com/takehaya/Vinbero/commit/b70c38a3d0753c9ede387f41275cfb8209bdd91a))
* **cplane:** run one condemned-group sweep at a time ([a28942e](https://github.com/takehaya/Vinbero/commit/a28942e233637f3f36aeaf5bde929de341bb5637))
* **cplane:** show a refused groups declaration until a replay repairs it ([df31874](https://github.com/takehaya/Vinbero/commit/df31874242840ff16745663092e24ab4e5a879b5))
* **cplane:** stamp a group with the generation read at its check, and log source findings from the sweeper ([e9252f0](https://github.com/takehaya/Vinbero/commit/e9252f077a8f32eeff58e18ff7f6a31ff40c1a42))
* **cplane:** start no snapshot of a replacing plugin before its registration takes over ([6628c44](https://github.com/takehaya/Vinbero/commit/6628c4484e1fd68ef6851949dd0fd8da4357b7bd))
* **cplane:** start no snapshot of a replacing plugin before its registration takes over ([13afbb2](https://github.com/takehaya/Vinbero/commit/13afbb2c6e7e32e8aabc8ac11aa50dfa02c7f1a2))
* **cplane:** sweep non-inventory leftover SIDs at restore and hold unadopted SIDs until headend expiry succeeds ([ae6a199](https://github.com/takehaya/Vinbero/commit/ae6a1999e01d3c548a43851071df458d3267a11f))
* **cplane:** track claimed deliveries across abandon and version cleanup completions ([59d4c91](https://github.com/takehaya/Vinbero/commit/59d4c91f3b87c4c4ec93824f7c4cee2182ace5ae))
* **cplane:** unwrap input-policy configure envelope in opaque-session example ([dbd4b36](https://github.com/takehaya/Vinbero/commit/dbd4b366e5b4cfa8f383225fbfa5346c41f404ac))
* **cplane:** unwrap input-policy configure envelope in opaque-session example ([a9e3d5c](https://github.com/takehaya/Vinbero/commit/a9e3d5c96c9a00887e17a867204dbfa8cea4b5b3))
* **endpoint:** hand unresolved adjacency neighbours to tc instead of dropping ([f329147](https://github.com/takehaya/Vinbero/commit/f329147a20ca1abe71534f66c09979a1a3ab6ac7))
* **endpoint:** hand unresolved adjacency neighbours to tc instead of dropping ([78f6f93](https://github.com/takehaya/Vinbero/commit/78f6f93b2e4fdb8120a12bf5d2ee9471ef577f18))
* **endpoint:** strip the VRF device tag in the uSID forward lookup ([46a5d25](https://github.com/takehaya/Vinbero/commit/46a5d25d88105da737348af19c06df6a9f1ac044))
* **examples:** address opaque-session review findings (endianness, withdrawal, retry, cleanup) ([88779eb](https://github.com/takehaya/Vinbero/commit/88779eb41c39d177453c08b57330aec36ab9954f))
* **export:** count a delete that failed after removing the entry as done ([6c71038](https://github.com/takehaya/Vinbero/commit/6c71038550e47dc37edaaf919ba7a537561adc90))
* **export:** keep the function while another prefix is at the address ([9afdc44](https://github.com/takehaya/Vinbero/commit/9afdc4445acb5375ab4ebb998170e0db270bbdfd))
* **export:** release the function of a SID whose delete failed after removing it ([8c8b5d4](https://github.com/takehaya/Vinbero/commit/8c8b5d4906b84d7100ed813bccd2f77526c84601))
* **export:** release the function of a SID whose delete failed after removing it ([0d9787c](https://github.com/takehaya/Vinbero/commit/0d9787cda5de574177cb76bb89459176033986f2))
* **export:** remove a pending SID only while its entry is the earlier run's ([ae36534](https://github.com/takehaya/Vinbero/commit/ae36534f14e37baf28851783b4c06bc21bbff812))
* **export:** retry the restart sweep's failed SID deletes ([609717a](https://github.com/takehaya/Vinbero/commit/609717a2cea5e6998716491acaec1b35f20dccf8))
* **export:** retry the restart sweep's failed SID deletes ([4d0de78](https://github.com/takehaya/Vinbero/commit/4d0de78a6e1380513b4360b724617b843dccaa9a))
* **export:** take back a service SID only in the VRF it was minted for ([0d34276](https://github.com/takehaya/Vinbero/commit/0d34276fe2cea02e7886939a91e0cf1801ece56f))
* **export:** take back a service SID only in the VRF it was minted for ([5964fc3](https://github.com/takehaya/Vinbero/commit/5964fc314f52852792689c6fa0a1c6425e8c91ce))
* **locator:** check and release an allocation by the locator entry it came from ([db3bcf2](https://github.com/takehaya/Vinbero/commit/db3bcf2b55393619667ea313b020c4cf55be6037))
* **locator:** do not hand out a released or still-installed SID function ([6b68c82](https://github.com/takehaya/Vinbero/commit/6b68c829f037fc66b7fdfca9ab243e37552edcba))
* **locator:** do not hand out a released or still-installed SID function ([b2ac036](https://github.com/takehaya/Vinbero/commit/b2ac036d82673b0375495752e2f15991c0ef5a7c))
* **locator:** mark only canonical SIDs, in every enclosing locator, and keep shared addresses ([980bb8e](https://github.com/takehaya/Vinbero/commit/980bb8e04e49ac3f5485fb41f35a7ac2dcaee67e))
* **locator:** mark the longest prefix at an address first so a stale exporter SID is found ([dc84292](https://github.com/takehaya/Vinbero/commit/dc8429279632549f7c79dc8946995502ad8536ee))
* **locator:** pass released functions ahead of the cursor and keep functions an entry may still use ([cb4e351](https://github.com/takehaya/Vinbero/commit/cb4e351bb5502dc1739ed10c84af157fe7df0303))
* **locator:** refuse an allocation whose locator is gone before its range is checked ([1ca8880](https://github.com/takehaya/Vinbero/commit/1ca8880389c9c869a49cce4a205cef51a16ce452))
* **locator:** return concurrent reservation when usable check refuses or pool exhausts ([f2b85fe](https://github.com/takehaya/Vinbero/commit/f2b85fe170a76b6c4a89e61832cf2185e3614ce1))
* **netresource:** keep draining rule watch socket after ENOBUFS ([c8b7980](https://github.com/takehaya/Vinbero/commit/c8b798048fe4e36d31a3bad8733f8a9c7debdf0a))
* **netresource:** treat a bridge port that goes during removal as gone ([e35a5fa](https://github.com/takehaya/Vinbero/commit/e35a5fafc30c66e35a1b5e8f64481c2f1fed04c6))
* **packet:** return an error for an SRH shorter than its segment list ([153d7e3](https://github.com/takehaya/Vinbero/commit/153d7e3d4197d182c0447ee776498b3a0972ee9f))
* **packet:** return an error for an SRH shorter than its segment list ([19d0ca0](https://github.com/takehaya/Vinbero/commit/19d0ca0aab18145d51c471d286e855ecadbe9e8f))
* **server:** accept the full uint64 range for 64-bit plugin aux integers ([d78d9bd](https://github.com/takehaya/Vinbero/commit/d78d9bd9ea0d6df7e17ff7c016fd57c975f3f7e0))
* **server:** accept the full uint64 range for 64-bit plugin aux integers ([599efb8](https://github.com/takehaya/Vinbero/commit/599efb86f77d4b5e260789603b0a872302525cf0))
* **server:** count only the local SIDs whose lookup uses the ingress port ([3a6e921](https://github.com/takehaya/Vinbero/commit/3a6e921d283f0f06e40042bf092e382650e3e680))
* **server:** do not count a held address as a flushed SID ([c763ca9](https://github.com/takehaya/Vinbero/commit/c763ca94fe4ee25466aa2f4322207a5d61babf8e))
* **server:** never reload an XDP plugin whose registration did not complete ([ec8b4e8](https://github.com/takehaya/Vinbero/commit/ec8b4e816b8bf8fb043f13d9ece028a3b4670712))
* **server:** reload XDP plugins before the devices are attached and keep records consistent ([e4da27a](https://github.com/takehaya/Vinbero/commit/e4da27aab9eb73a60bf8f6f6713c9a42ac4f9694))
* **server:** sync the record directory and report record failures accurately ([d1ae324](https://github.com/takehaya/Vinbero/commit/d1ae324fdd65a0fb28dd8f9bd2ba9c0b9b05a847))
* **server:** sync the record directory and report record failures accurately ([e21b377](https://github.com/takehaya/Vinbero/commit/e21b37779e4cc8ece36b59d75517c07d77c5359a))
* **server:** unbind a proxy circuit only for a SID this delete removed ([48a55db](https://github.com/takehaya/Vinbero/commit/48a55db6ea89d599ae8ffc17c3c41436c3a0a743))
* **server:** unbind a removed SID's circuit when a later delete step fails ([d600431](https://github.com/takehaya/Vinbero/commit/d60043104ad4cc03812a4d063c9ca86cf01de960))
* **server:** write an XDP plugin's record before it replaces the slot's program ([b6c7246](https://github.com/takehaya/Vinbero/commit/b6c7246eaea9af3e9464c47115c5574833f0cc86))
* **sid:** escape identities independently of the Unicode tables ([b06cee3](https://github.com/takehaya/Vinbero/commit/b06cee35d96f710bdfcaf4fd788f91542cdc8aca))
* **sid:** identify API requests by device name and a canonical form ([7651044](https://github.com/takehaya/Vinbero/commit/76510441da6d27f120af30b664ec95934e079495))
* **sid:** name a vrf_id in a SID identity only once it is on disk ([63a4691](https://github.com/takehaya/Vinbero/commit/63a4691cb179fa61bcdb2491e49bafc6a649ff2d))
* **sid:** refuse an identity-taking install with no identity ([60158db](https://github.com/takehaya/Vinbero/commit/60158dbcc74ed6aefa942a6b3b6236f24a611c95))
* **sid:** take a SID's VRF from the binding that holds it ([d5bc26c](https://github.com/takehaya/Vinbero/commit/d5bc26c7188d235b4a3603568d949ca1f1589479))
* **vinbero:** attach TCX before XDP and replace TC first on takeover ([7e0b719](https://github.com/takehaya/Vinbero/commit/7e0b71924a47e57424fdeadd68bb8e9235583d73))
* **vinbero:** attach TCX before XDP and replace TC first on takeover ([8aa3712](https://github.com/takehaya/Vinbero/commit/8aa3712989e5c9a628d410648cfe012e1b322e2c))
* **vinbero:** attach the TCX link anew when its early takeover fails ([3fec558](https://github.com/takehaya/Vinbero/commit/3fec558a24b6821c2e570447b8f1c1af9ba00434))
* **vinberod:** open the BGP port only after the neighbors are added ([a02e3c7](https://github.com/takehaya/Vinbero/commit/a02e3c76d00570309bd6e556cc05e5ecd76b8a8b))
* **vinberod:** open the BGP port only after the neighbors are added ([e012a11](https://github.com/takehaya/Vinbero/commit/e012a110c0935ac0a9a21105f378343d61dcf31e))
* **vinberod:** warn only for a passive neighbor with a graceful restart family ([262af38](https://github.com/takehaya/Vinbero/commit/262af383bee3e40d821a6f1a99ed4971fc4fd695))
* **vinbero:** keep a new XDP link from running next to an earlier TC program ([e28bc21](https://github.com/takehaya/Vinbero/commit/e28bc21b38f1938dd63e9d97f9c006137bf84353))
* **vinbero:** stop the SID hold sweep before closing the maps ([5f8c2b3](https://github.com/takehaya/Vinbero/commit/5f8c2b33672e5bb6bfd02fddcc7204e16d140cb9))
* **vrfbgp:** drop a refused bind's VRF object only when nothing names it ([ebda28e](https://github.com/takehaya/Vinbero/commit/ebda28e0b988d29f998a7129236ac519b6542213))
* **vrfbgp:** drop the VRF object a refused bind created ([df3997f](https://github.com/takehaya/Vinbero/commit/df3997fd6513f1e5ad08ad0c3e17e50bd33fd249))
* **vrfbgp:** stamp the binding BindingByRD returns ([b455228](https://github.com/takehaya/Vinbero/commit/b4552282305607b9a09d270eaef2e2d3f0b26270))
* **vrfbgp:** stamp whether a binding's vrf_id is on disk in one place ([cd68acd](https://github.com/takehaya/Vinbero/commit/cd68acd64b5746073f0517ec0617e0d8ff6fc05d))
* **vrf:** check that a port's master is still the VRF's device ([e86a3cd](https://github.com/takehaya/Vinbero/commit/e86a3cd1f3f9d2baeb5a83ebe609a808890fb541))
* **vrf:** count only the plain l3mdev rule, and decide it after the config ([455888d](https://github.com/takehaya/Vinbero/commit/455888db47a92781f9b6c7fe5c98d9d5379ddbd3))
* **vrf:** do not dereference a missing VRF when releasing a runtime AC ([6a78909](https://github.com/takehaya/Vinbero/commit/6a789095ab9ad070d55c3b7b3bce96b5422b0e5e))
* **vrf:** do not dereference a missing VRF when releasing a runtime AC ([b17c917](https://github.com/takehaya/Vinbero/commit/b17c9172b002efe96d46b4a244ff711b416e268d))
* **vrf:** find a closed VRF's device by its name in the member check ([16d370e](https://github.com/takehaya/Vinbero/commit/16d370e8b2b6ab62a3c5a593591decfe1bf66818))
* **vrf:** find a closed VRF's device by its name in the member check ([f591c37](https://github.com/takehaya/Vinbero/commit/f591c37aea4d900a9f7ffcd18d235ef755f7f6f1))
* **vrf:** find a VRF's device by its name, not by a stored ifindex ([c363b4a](https://github.com/takehaya/Vinbero/commit/c363b4a18a7a46183a125d721d0535a44614fddf))
* **vrf:** keep the l3mdev rule when a device joins a VRF with ACs ([82c2753](https://github.com/takehaya/Vinbero/commit/82c2753ab6437e47a5b32484437e1e8f2fa46200))
* **vrf:** match a port's ACs by ifindex, as the data plane does ([df9badb](https://github.com/takehaya/Vinbero/commit/df9badb20e6e57ef0f8137b3c8c34d7e17c3e4b0))
* **vrf:** name a closed VRF's port that only a global tagged AC exposes ([c0a9065](https://github.com/takehaya/Vinbero/commit/c0a906588861148389e876f0441b7eff93693539))
* **vrf:** name every selector of a warned rule, and keep the rule after a failed VrfCreate ([4da6fb4](https://github.com/takehaya/Vinbero/commit/4da6fb44c9852e314e99b6c23ca8134bd508e040))
* **vrf:** warn about every rule read before the l3mdev rule, per family ([66c2530](https://github.com/takehaya/Vinbero/commit/66c2530b343ea94b0c7892b94e6751b4bada4b77))


### ⚡ Performance Improvements

* **bpf:** re-resolve encap next hops only for routes covering a destination ([9bf9eec](https://github.com/takehaya/Vinbero/commit/9bf9eeca9b6dd4cc35e3553eeb1f413632fc79ce))
* **bpf:** re-resolve encap next hops only for routes covering a destination ([f085e9c](https://github.com/takehaya/Vinbero/commit/f085e9cdabaaa76a7007788cf091aa6ccf476092))
* **bpf:** resolve encapsulation next hops again only for route changes they can see ([abcb4cf](https://github.com/takehaya/Vinbero/commit/abcb4cf7ec781ebe9b97b1cc108ef042c61a3389))
* **bpf:** resolve encapsulation next hops again only for route changes they can see ([05e91be](https://github.com/takehaya/Vinbero/commit/05e91beb025f5e262ef4f164b9ad032c42516452))
* **cni:** check the VRF without making vinberod dump every link ([4d3eecc](https://github.com/takehaya/Vinbero/commit/4d3eecccb83d8996f2c727017c5487aa71f05b98))
* **cni:** check the VRF without making vinberod dump every link ([8c53d02](https://github.com/takehaya/Vinbero/commit/8c53d0245ee75f7a073c3f8b2b8bd60d896e2ceb))
* **cni:** create veth peer directly in pod netns ([ad61a59](https://github.com/takehaya/Vinbero/commit/ad61a590518695ed0305c3bc2bc86e96475a81b9))
* **cni:** create veth peer directly in pod netns ([0ea706c](https://github.com/takehaya/Vinbero/commit/0ea706cac0f0abbae763801751759121c9fc25cc))
* **cplane:** apply sparing input-loss cleanup as a group delta ([14e8447](https://github.com/takehaya/Vinbero/commit/14e8447b16f7c2bac32a407baebcf7eeb9906280))
* **cplane:** apply sparing input-loss cleanup as a group delta ([557b0e1](https://github.com/takehaya/Vinbero/commit/557b0e14b647a015d864f4f6b2c62d797996c2a7))
* **netlink:** list a routing table with strict checking ([e03de67](https://github.com/takehaya/Vinbero/commit/e03de67c75ee0ccba1896736cbb7fcc11e93cc5a))
* **netlink:** list a routing table with strict checking ([3cc467f](https://github.com/takehaya/Vinbero/commit/3cc467f3f5e88a1f940689ea53355ae97cda2e13))
* **netlink:** resolve primary interface ifindex without RTNL and cache l3mdev rule dumps ([eaad5f1](https://github.com/takehaya/Vinbero/commit/eaad5f1e7ca80920f547fa21ecb4c8365069463d))
* **netlink:** resolve primary interface ifindex without RTNL and cache l3mdev rule dumps ([7a7c99d](https://github.com/takehaya/Vinbero/commit/7a7c99d49929b6bc5fa9c33d4454470c038900f1))
* **netlink:** skip unneeded RTNL queries and dumps on link deletion and AC removal ([72ea019](https://github.com/takehaya/Vinbero/commit/72ea019e17df271418a2c34069c802383802b6a0))
* **netlinkwatch:** skip unneeded table dumps and narrow family on link deletion ([bdc6b7d](https://github.com/takehaya/Vinbero/commit/bdc6b7de8c97a35f2c6d45a93b3bc68b2bff1a90))
* **sdk:** trim retained RouteView paths and reduce WASM guest allocations ([2e27cef](https://github.com/takehaya/Vinbero/commit/2e27cef5fde276d6744aa57fa1cebdb763de2d8c))
* **sdk:** trim retained RouteView paths and reduce WASM guest allocations ([9da682e](https://github.com/takehaya/Vinbero/commit/9da682ec3acc6ea6e4df6be72a6c63334236bfd1))
* **sdk:** use O(1) swap-remove for RouteView prefix index ([8c9f381](https://github.com/takehaya/Vinbero/commit/8c9f381667a9bf78ad68853d8013aef13668cd19))
* **server:** read only the VRF's ports for the member check after an AC removal ([e53f82b](https://github.com/takehaya/Vinbero/commit/e53f82b7efae2b32a37affde8101d868e966e2d9))
* **server:** read only the VRF's ports for the member check after an AC removal ([0a237a2](https://github.com/takehaya/Vinbero/commit/0a237a2f9744503423e58c0112557499cfeddbbd))
* **vinbero:** skip RTNL lookups in device watch for untracked interfaces ([e0ad976](https://github.com/takehaya/Vinbero/commit/e0ad9760b9feaad0e3c255da8f76a62332b99de2))
* **vrf:** ask netlink only for ACs whose interface changed ([36f3935](https://github.com/takehaya/Vinbero/commit/36f3935f460bc32bb4047e17b0c3d8a4d0126738))
* **vrf:** ask netlink only for ACs whose interface changed ([8b91b15](https://github.com/takehaya/Vinbero/commit/8b91b15b42dadac9bacb5da6c9b04db60bf9632b))
* **vrf:** skip VRF port dump on AC removal for detached interfaces ([5e78972](https://github.com/takehaya/Vinbero/commit/5e789727c789db9e39b36e6b207c63e45169b052))


### 📝 Documentation

* **bgp:** cite where FRR stops dialing while it waits for a restarting peer ([4cb37f0](https://github.com/takehaya/Vinbero/commit/4cb37f0648548f0c19761cc965a33c740b278be4))
* **bpf:** say when a kept aux index is freed ([786e58f](https://github.com/takehaya/Vinbero/commit/786e58fe5e854157521228fcd998956422b67226))
* **bpf:** say why the delete and the hold free an aux index without a read ([a70103a](https://github.com/takehaya/Vinbero/commit/a70103a5c25a595f3b51aa85e282ffc15e05df2f))
* **bum:** state that BUM copies and the uplink probe look up like unicast encap ([46d92ec](https://github.com/takehaya/Vinbero/commit/46d92ecea44257849db0441d7f90cbc95cf176bf))
* **bum:** state the rebuild on a front door change, and what the closed-VRF refusal looks at ([9620cef](https://github.com/takehaya/Vinbero/commit/9620cefc0ed36675143facf6c238ffb6f931a236))
* **cplane:** describe a registration that panics before the old instance stops, and a binding edit during the handover ([6880910](https://github.com/takehaya/Vinbero/commit/6880910e0f59b05bdcaa22370c81d19ece8d6020))
* **cplane:** describe a replacing plugin that stops before it takes over ([b51d5a9](https://github.com/takehaya/Vinbero/commit/b51d5a9008d79b05c6af7bee00f5be537c20b914))
* **cplane:** describe how the host removes groups naming a source no longer live ([6b1a88b](https://github.com/takehaya/Vinbero/commit/6b1a88b3b8321c95ce3585be51c7f5b02dd49f43))
* **cplane:** describe the in-place path in the inventory section ([f92ba0b](https://github.com/takehaya/Vinbero/commit/f92ba0b9293820523229d38f2680275283216156))
* **cplane:** describe the MUP and EVPN outputs a composition declares ([492194f](https://github.com/takehaya/Vinbero/commit/492194f4fe125041c202ddb0caeb7317a88ade72))
* **cplane:** describe the restored groups a restart adopts and their limits ([292fc46](https://github.com/takehaya/Vinbero/commit/292fc468668f147d5e9e45f1ae94058c0288cfa3))
* **cplane:** document per-group input loss and T_stale ([630e9a4](https://github.com/takehaya/Vinbero/commit/630e9a4e9ace6d166801dfd8e5fd06030c46be04))
* **cplane:** document the limits around the decap VRF refusal and input-policy restarts ([76c30df](https://github.com/takehaya/Vinbero/commit/76c30dfb5b50460b165eaa9f8be621b72449a1d3))
* **cplane:** list the mup and evpn capabilities in the capability table ([d3db4f7](https://github.com/takehaya/Vinbero/commit/d3db4f76a54e46512ecf3ceea70ca7ea8b3b9eac))
* **cplane:** list the mup and evpn capabilities in the capability table ([ca2a77c](https://github.com/takehaya/Vinbero/commit/ca2a77c18c7f3bdf496bca180c45417f8c34ea96))
* **cplane:** say how retries differ under an input policy ([10ad59d](https://github.com/takehaya/Vinbero/commit/10ad59d7c4aab4072b3a0b459148d4e3deb00c30))
* **cplane:** say inherited groups keep their stamps ([e42ef66](https://github.com/takehaya/Vinbero/commit/e42ef66567137aa2c87e16609660c7dae1f6126f))
* **cplane:** say that decap grants do not survive a daemon restart ([b3b50e4](https://github.com/takehaya/Vinbero/commit/b3b50e479acafe2240fa9d137357a4bcf2bd2bd9))
* **cplane:** state what ends a handover a plugin stops during ([54c5547](https://github.com/takehaya/Vinbero/commit/54c55479292cf474362f4765b0a6dd45f1b24d2e))
* **export:** say what a failed service SID record write leaves in the file ([e9388a0](https://github.com/takehaya/Vinbero/commit/e9388a0a6caa591fdd27a4c3ec007f5aa24d7b46))
* **forwarding:** limit the MTU note to the XDP redirect and the tc hand-over ([a69d524](https://github.com/takehaya/Vinbero/commit/a69d5249236632b379b680fc33ec2a584c243f4e))
* **forwarding:** state that decap forwarding does not check the egress MTU ([4bbc003](https://github.com/takehaya/Vinbero/commit/4bbc00318fe8af1e533dedd11b287aac44c2ea67))
* **locator:** note that replacing a uA still releases its CSID ([85a9e20](https://github.com/takehaya/Vinbero/commit/85a9e206d6564f0fd35362e818f3f067cf7e79e1))
* make CLI examples and config references match the code ([24a1011](https://github.com/takehaya/Vinbero/commit/24a1011b60aac6d317541d5490f24b2e738ed76d))
* make CLI examples and config references match the code ([d934ada](https://github.com/takehaya/Vinbero/commit/d934adaa81aeebc639ee7ad51b17561e857abba4))
* **sdk:** say which packet children copyPacketValue leaves shared ([6b94308](https://github.com/takehaya/Vinbero/commit/6b94308745a758d02d836c7ae6bd1c4d951bd3bb))
* **sdk:** say which packet children copyPacketValue leaves shared ([8c8bf08](https://github.com/takehaya/Vinbero/commit/8c8bf083a75bd75f762458178b2c2bc097d100d9))
* **sdk:** state that SID action 0 marks a held address ([0cb8bbc](https://github.com/takehaya/Vinbero/commit/0cb8bbc5e1b22a068823b1929533b70547b9e50a))
* **sid:** keep the SID hold time at 0 until allocation avoids held addresses ([ca912f9](https://github.com/takehaya/Vinbero/commit/ca912f923838e96b1ac1a847b9a8a184bcf0ddb6))
* **sid:** plugin SID allocation skips held addresses ([af4e988](https://github.com/takehaya/Vinbero/commit/af4e988f540cda1fc05ff2c1deff7b8f28fa9ed1))
* **sid:** say which allocations avoid held addresses ([b6cd7e3](https://github.com/takehaya/Vinbero/commit/b6cd7e30ed2b08b9b3ae9aabe5497f7953d4f460))
* **sid:** state what a failed end of hold leaves, and show the hold time at 0 ([96e9cb5](https://github.com/takehaya/Vinbero/commit/96e9cb560f12ed525009f270afb053775088b345))
* **sid:** state which SID allocations avoid held addresses as a limit ([fce3d3d](https://github.com/takehaya/Vinbero/commit/fce3d3dc0a7093d590657e1ad2dc5925c9570d50))
* **usid:** state that uT and End.T(REPLACE) read only the VRF's table ([7c1d4ce](https://github.com/takehaya/Vinbero/commit/7c1d4cebc05436fac5118e2c3e48a70b73d1b9c5))
* **vrf:** name the decapsulation counter a miss in a VRF's table also increments ([a23a682](https://github.com/takehaya/Vinbero/commit/a23a6826c6a270a9f4acfc928babbf00c7bf3736))
* **vrf:** say it is the kernel that does not put a deleted l3mdev rule back ([5bb64ef](https://github.com/takehaya/Vinbero/commit/5bb64ef497903805ce8ee8550afa90b55f4bd3f5))
* **vrf:** say that a vrf_name sets the device a SID looks up on ([a29801a](https://github.com/takehaya/Vinbero/commit/a29801af228296ef09cc745ef80889656cc5ab02))
* **vrf:** say that only a managed VRF with a device silences the renamed-device warning ([57ad0e5](https://github.com/takehaya/Vinbero/commit/57ad0e537105badd852c0f6e502198d2acf6c359))
* **vrf:** state how to send a VRF's traffic out of it on purpose ([6b12c30](https://github.com/takehaya/Vinbero/commit/6b12c300a71a20f558c9f311d6f7afaa72e273ee))
* **vrf:** state that a deleted l3mdev rule is added again and how to keep it out ([8dc7db3](https://github.com/takehaya/Vinbero/commit/8dc7db3cd8a8e0a8221ca94c7f1a8925896a20ea))
* **vrf:** state that the direct lookup needs a SID bound to a VRF device ([e2e8163](https://github.com/takehaya/Vinbero/commit/e2e81633dc577140717ef326b05f99c998ba2fcc))
* **vrf:** state the rule order the l3mdev warning follows ([ceb243d](https://github.com/takehaya/Vinbero/commit/ceb243d26111c8fede52189f412044eb898ffee6))
* **vrf:** state when a device create keeps the l3mdev rule, and the uid and VLAN cases ([77b7c63](https://github.com/takehaya/Vinbero/commit/77b7c6374924ec3094f025cc9098c6ecbfd03102))
* **vrf:** state when vinberod adds the l3mdev rule and what it warns about ([e4dbbd0](https://github.com/takehaya/Vinbero/commit/e4dbbd04c7d8943ffe92bc49e3dea4a57d6dac64))
* **vrf:** state which l3mdev rule counts and when the start adds it ([50819f3](https://github.com/takehaya/Vinbero/commit/50819f3e09ed0f5fcc0657568db6e12fb0544439))


### 🔧 Miscellaneous Chores

* **bpf:** commit the BPF objects the CI toolchain builds ([85ef3a0](https://github.com/takehaya/Vinbero/commit/85ef3a0ce8919ff7ea9fb0c4f5943e5321affe63))
* **bpf:** regenerate BPF objects with the CI toolchain ([a159851](https://github.com/takehaya/Vinbero/commit/a15985160591ce6518920baa842c3cb9e5fa1799))
* **bpf:** regenerate BPF objects with the CI toolchain ([aaa83d2](https://github.com/takehaya/Vinbero/commit/aaa83d2a63803da477a214ce81c6a40c87265d80))
* **bpf:** regenerate the BPF objects for the held-address drop ([47f9c40](https://github.com/takehaya/Vinbero/commit/47f9c4024e00767e3d67688e6f8a846e0b57b81d))
* **bpf:** regenerate the BPF objects for the marker-only drop ([b096f63](https://github.com/takehaya/Vinbero/commit/b096f630ffb0e4c8e0e13a4b638ad3cfded8d319))
* **deps:** take StartListening into the GoBGP fork ([cb4062b](https://github.com/takehaya/Vinbero/commit/cb4062b5060cb9f9f6d63c09b40d1fdde161c04b))
* **deps:** take the TCP-AO listener error into the GoBGP fork ([764ebf8](https://github.com/takehaya/Vinbero/commit/764ebf80ac1b3027d832f890281f369b2e3da386))
* merge main into fix/adjacency-no-neigh ([203bb0c](https://github.com/takehaya/Vinbero/commit/203bb0c35a7d9623534d99d16b731d13042bc124))
* merge main into fix/attach-tcx-first ([9c0300a](https://github.com/takehaya/Vinbero/commit/9c0300a03e208acac0973356e5a00e998912af7e))
* merge origin/main into feat/sid-installer-identity ([0b9832e](https://github.com/takehaya/Vinbero/commit/0b9832e1a22639a1476459c0dc05ac9ce4ca5375))
* merge origin/main into feat/sid-installer-identity ([55b2ad1](https://github.com/takehaya/Vinbero/commit/55b2ad10f16ebc697c0cc6d3009c89b679a1d0e6))
* **sdk:** regenerate the custom-behavior example module ([9d3d06a](https://github.com/takehaya/Vinbero/commit/9d3d06a0a4ce87a6c60026376cf5787f44bfe066))


### ♻️ Code Refactoring

* **bgp:** lower reprobeSRPolicy cognitive complexity from 27 to 5 ([25ee602](https://github.com/takehaya/Vinbero/commit/25ee602960eec895cbbd245d3b540510fa45a5da))
* **bgp:** lower reprobeSRPolicy cognitive complexity from 27 to 5 ([9842527](https://github.com/takehaya/Vinbero/commit/984252758ac443ae7693835a01a54e1e00d2419c))
* **bpf:** split reverse-map and ESI ext writes out of createBdPeerLocked ([7a60405](https://github.com/takehaya/Vinbero/commit/7a6040516d3256971f24d44f7dc6e406e27f876a))
* **bpf:** split reverse-map and ESI ext writes out of createBdPeerLocked ([8bd4f83](https://github.com/takehaya/Vinbero/commit/8bd4f833e12972e2e07b609da06fc30d44e5f3b1))
* **bpf:** split the scan and per-key delete out of ageFdbEntries ([437d3b4](https://github.com/takehaya/Vinbero/commit/437d3b47b7c87b395a4bbd80154317cae90e98a0))
* **bpf:** split the scan and per-key delete out of ageFdbEntries ([0db65f1](https://github.com/takehaya/Vinbero/commit/0db65f19eecc9da2a5b78327f0d90ccf469d2de0))
* **bpf:** split validation, rollback and replace trim out of PutEcmpGroup ([2b3c985](https://github.com/takehaya/Vinbero/commit/2b3c985b4556e1ac3ec996fa5b90930be0217798))
* **bpf:** split validation, rollback and replace trim out of PutEcmpGroup ([3866ebb](https://github.com/takehaya/Vinbero/commit/3866ebb5a9b3276db7f796a225c1adb48bd03f9a))
* **cplane:** extract input delegation checks into helpers ([32adf76](https://github.com/takehaya/Vinbero/commit/32adf76e357f07cfb324acb2dc57cb2297b040b7))
* **cplane:** extract input delegation checks into helpers ([d41607e](https://github.com/takehaya/Vinbero/commit/d41607efde621124cc8f0a6196a45e51e7b33407))
* **cplane:** keep a generation's life in one state ([633fd0d](https://github.com/takehaya/Vinbero/commit/633fd0dce742a03104d2ffae41c455d0a60afb0d))
* **cplane:** lower Store.load cognitive complexity from 26 to 10 ([01204e4](https://github.com/takehaya/Vinbero/commit/01204e4b9debb77bb01399fa57e471945cd72996))
* **cplane:** lower Store.load cognitive complexity from 26 to 10 ([eaecbed](https://github.com/takehaya/Vinbero/commit/eaecbedf380391b79f0ffbe50d7b1c571044ebbd))
* **cplane:** lower Store.Save cognitive complexity from 26 to 8 ([5e4d9cb](https://github.com/takehaya/Vinbero/commit/5e4d9cb11376bedf83388ef677cf83c7c0c1ac62))
* **cplane:** lower Store.Save cognitive complexity from 26 to 8 ([c73f0aa](https://github.com/takehaya/Vinbero/commit/c73f0aaaea00d0fe3aa1bfaa878af0616d261276))
* **cplane:** reduce AdvertiseSet.Apply cognitive complexity ([3304d31](https://github.com/takehaya/Vinbero/commit/3304d31b72c9031b780a57602d22086d0eae1485))
* **cplane:** reduce checkGrantsExclusive cognitive complexity ([b4a4eaf](https://github.com/takehaya/Vinbero/commit/b4a4eaf6c4388bc3e77da8cb5c20645b989ce0de))
* **cplane:** split EVPN segment-update candidate scan ([f4fc215](https://github.com/takehaya/Vinbero/commit/f4fc21517b2f5e45f6337b4399581c3b95c1761a))
* **cplane:** split EVPN segment-update candidate scan ([48c8cc9](https://github.com/takehaya/Vinbero/commit/48c8cc95d07a63fad7887c36cbcf62af96941f23))
* **cplane:** split input delivery prepare into per-event helpers ([389322d](https://github.com/takehaya/Vinbero/commit/389322d8d76f0a765702067514aaf40f975ad792))
* **cplane:** split input delivery prepare into per-event helpers ([52beadd](https://github.com/takehaya/Vinbero/commit/52beadd8bc44cb4d7525c91d2e6a4cdf78541135))
* **cplane:** split ReadServiceSID by wire level ([1d9a654](https://github.com/takehaya/Vinbero/commit/1d9a654be3cc6e65c39081d89de4971104885c73))
* **cplane:** split ReadServiceSID by wire level ([e1a15a3](https://github.com/takehaya/Vinbero/commit/e1a15a392fe682418629f9d4f166a8cb15db31ab))
* **evpncontroller:** reduce reconcile cognitive complexity ([a0e51ba](https://github.com/takehaya/Vinbero/commit/a0e51bac2e68096a57e478a793873298eb2ac69e))
* **evpncontroller:** split reconcile into staged helpers ([398ecb5](https://github.com/takehaya/Vinbero/commit/398ecb59b5e352b2b667cc553a0116abdf7ac852))
* extract helpers to reduce cognitive complexity in startup and cplane apply ([f60a3eb](https://github.com/takehaya/Vinbero/commit/f60a3eb4862fdd08b4ffa8141ca61cbe05cf2c94))
* **fibmode:** lower parseRule cognitive complexity ([08dd210](https://github.com/takehaya/Vinbero/commit/08dd21044a88481eb773439c96de809bb01e7d1a))
* **fibmode:** split parseRule header and attribute checks ([1413aaa](https://github.com/takehaya/Vinbero/commit/1413aaa04e0c3d892949d4729df24c3c4ce41279))
* **gobgp:** lower copyPacketValue cognitive complexity from 27 to 4 ([2388292](https://github.com/takehaya/Vinbero/commit/238829293b2db69c15ca2e369c8d5a40438de8f4))
* **gobgp:** lower copyPacketValue cognitive complexity from 27 to 4 ([82be1ec](https://github.com/takehaya/Vinbero/commit/82be1ece540f0b702e3d3c087018258143dd5ae8))
* **gobgppath:** lower copyPacketValue cognitive complexity from 27 to 4 ([5c9c083](https://github.com/takehaya/Vinbero/commit/5c9c083b38d038f03f0df47620f3362491f07979))
* **gobgppath:** lower copyPacketValue cognitive complexity from 27 to 4 ([4513d65](https://github.com/takehaya/Vinbero/commit/4513d65daaf7c593c3eb92f5c98986509c9435dc))
* **headend:** extract validation and quota helpers from prepareFamilySets ([d49cefa](https://github.com/takehaya/Vinbero/commit/d49cefae1b7db8e91a482e9804597fcae216fd36))
* **headend:** split prepareFamilySets validation and quota accounting ([b8b8038](https://github.com/takehaya/Vinbero/commit/b8b8038b18bc8ce608f5ff5934697397c01621a9))
* **jsonconfig:** split checkKeys into key and value steps ([4a5e3d3](https://github.com/takehaya/Vinbero/commit/4a5e3d3de378eafd62e4eb3370e79d0dc6d32df0))
* **jsonconfig:** split checkKeys into key and value steps ([116eeeb](https://github.com/takehaya/Vinbero/commit/116eeebfb0129886ba34a16bfe18d47b4b99da1b))
* **locator:** lower Locator.Validate cognitive complexity ([27b3400](https://github.com/takehaya/Vinbero/commit/27b34006cbbb925efa931f25bf17247bd436873c))
* **locator:** split Validate into per-check helpers ([a776b18](https://github.com/takehaya/Vinbero/commit/a776b189e063752f6540d5c82215e9eba93e88bd))
* **netresource:** split openHeldTablesLocked into per-step helpers ([750ac31](https://github.com/takehaya/Vinbero/commit/750ac31bce78f5a31fd1e8407f7d6f2b4ff84f7f))
* **netresource:** split openHeldTablesLocked into per-step helpers ([644a7ea](https://github.com/takehaya/Vinbero/commit/644a7ea3cf4a5bbb6698413d9b0888d402ff1776))
* reduce cognitive complexity in startup and cplane apply hotspots ([e047544](https://github.com/takehaya/Vinbero/commit/e047544811e4451f93ca57e35fa323463bc0584f))
* **server:** lower encodeInt cognitive complexity from 27 to 9 ([2ea1363](https://github.com/takehaya/Vinbero/commit/2ea13636b2408a84de79c314229351f25b5c0a27))
* **server:** lower encodeInt cognitive complexity from 27 to 9 ([a0422ef](https://github.com/takehaya/Vinbero/commit/a0422ef8e37075728231b5d00ab4c3c4e0178e46))
* **server:** split buildReplaceAux into per-check helpers ([6c66d32](https://github.com/takehaya/Vinbero/commit/6c66d32daaab49340aaf244bca683b41c518b339))
* **server:** split buildReplaceAux into per-check helpers ([ba3cafc](https://github.com/takehaya/Vinbero/commit/ba3cafc7d166b2f37124ea67a2c53a798b0597f7))
* **server:** split proxy bind, SID write and circuit unbind out of createOneSidFunction ([be06ecb](https://github.com/takehaya/Vinbero/commit/be06ecb74c392cd8f4ea2386bad1df573bddd5a5))
* **server:** split proxy bind, SID write and circuit unbind out of createOneSidFunction ([5cb8e4c](https://github.com/takehaya/Vinbero/commit/5cb8e4cf4224799b450339b55384b10fb2cea2e5))
* **server:** split shape check and pinned re-resolve out of allocateUsidFunctionPrefix ([9c8a709](https://github.com/takehaya/Vinbero/commit/9c8a7096aa8b6483e28bc8b96e685677b02edd1d))
* **server:** split shape check and pinned re-resolve out of allocateUsidFunctionPrefix ([c1b69f1](https://github.com/takehaya/Vinbero/commit/c1b69f1f05d733093aac8aff35cd8c1497db8749))
* **server:** split VrfDelete reference checks and teardown out of deleteOne ([ffe1031](https://github.com/takehaya/Vinbero/commit/ffe1031b3a5f96dfbbdc457aad08ec7bc4b9d799))
* **server:** split VrfDelete reference checks and teardown out of deleteOne ([c5f997d](https://github.com/takehaya/Vinbero/commit/c5f997d582e9160ef942f9c10d459c5685b5435a))
* **sid:** keep the service SID records as they are ([bbf59d6](https://github.com/takehaya/Vinbero/commit/bbf59d694dca367e330a702f5ecbb3be0089c439))
* **sid:** pass the identity each local SID is installed for ([8e7c030](https://github.com/takehaya/Vinbero/commit/8e7c03029acc47e3bbe4ce675ccf57218c928dbf))
* **sid:** pass the identity each local SID is installed for ([286de82](https://github.com/takehaya/Vinbero/commit/286de82411fca81d831fbccb0d790afdf3183860))
* **vinbero:** move link update handling out of watchOnce ([1077ad5](https://github.com/takehaya/Vinbero/commit/1077ad5e9de7196c75c73eefd6bc3ff2fb7f6bdb))
* **vinbero:** move link update handling out of watchOnce ([f42aeea](https://github.com/takehaya/Vinbero/commit/f42aeea39dd4d8831f6a411ec1eb08c737eff550))

## [0.1.1](https://github.com/takehaya/Vinbero/compare/v0.1.0...v0.1.1) (2026-08-17)


### 🎉 Features

* **api:** expose the ECMP path groups over RPC and vbctl ([#123](https://github.com/takehaya/Vinbero/issues/123)) ([bf01efa](https://github.com/takehaya/Vinbero/commit/bf01efa257e8dc258e49c879bda2ab323458aa1b))
* **bgp:** aggregate a VPN prefix's paths into one ECMP group ([#121](https://github.com/takehaya/Vinbero/issues/121)) ([135e362](https://github.com/takehaya/Vinbero/commit/135e362e297eb56fe761df8a7fa8b1b62df558e7))
* **bgp:** carry per-path identity on received routes ([#119](https://github.com/takehaya/Vinbero/issues/119)) ([ec61332](https://github.com/takehaya/Vinbero/commit/ec613324c27cf26db77e22be0327dc618089965d))
* **bpf:** End.AD dynamic proxy (service programming) ([#109](https://github.com/takehaya/Vinbero/issues/109)) ([f333baa](https://github.com/takehaya/Vinbero/commit/f333baabf1c381a2d989ca065199bb1e7b04ac72))
* **bpf:** End.AM masquerading proxy (service programming) ([#110](https://github.com/takehaya/Vinbero/issues/110)) ([30f1fed](https://github.com/takehaya/Vinbero/commit/30f1fed9c9547c4ef1a9a4663419c192f313cba6))
* **bpf:** End.AN for SR-aware services (service programming) ([#111](https://github.com/takehaya/Vinbero/issues/111)) ([e28e5db](https://github.com/takehaya/Vinbero/commit/e28e5dbcfb11fb0fab9fe8ed9a79f62f797a7e33))
* **bpf:** End.AS static proxy (service programming) ([#108](https://github.com/takehaya/Vinbero/issues/108)) ([91b5565](https://github.com/takehaya/Vinbero/commit/91b55652401e50bdbdf50f2cc0c2b26b038ae330))
* **bpf:** service programming return-path base (End.AS/AD/AM/AN groundwork) ([#107](https://github.com/takehaya/Vinbero/issues/107)) ([b851fa1](https://github.com/takehaya/Vinbero/commit/b851fa17d42fc2e6f71259dcd86299f71f1df053))
* **evpn:** decode RT1 Ethernet A-D routes ([#125](https://github.com/takehaya/Vinbero/issues/125)) ([8526d74](https://github.com/takehaya/Vinbero/commit/8526d745afd00d9797c61886a94704035022e913))
* **evpn:** RT1 aliasing で multi-homed segment を ECMP group に集約する ([#127](https://github.com/takehaya/Vinbero/issues/127)) ([005e1a5](https://github.com/takehaya/Vinbero/commit/005e1a56da7bc36aa6e089de10ae9324dc4d4093))
* **evpn:** RT1 Ethernet A-D を advertise し aliasing を interop 検証する ([#130](https://github.com/takehaya/Vinbero/issues/130)) ([12f11bb](https://github.com/takehaya/Vinbero/commit/12f11bbd0d95435b2647ba86a2d3a973ee412574))
* **fib:** install multipath kernel routes ([#122](https://github.com/takehaya/Vinbero/issues/122)) ([4077c9d](https://github.com/takehaya/Vinbero/commit/4077c9dbc952ad128e99a3fd01fb560bdc84cb66))
* **interop:** ecmp-2site シナリオで path group と prober を E2E 検証する ([#129](https://github.com/takehaya/Vinbero/issues/129)) ([fbb9a8a](https://github.com/takehaya/Vinbero/commit/fbb9a8a9f622d02efa8189417413422c25807a7f))
* **prober:** SR Policy transport を probe の journey に反映する ([#131](https://github.com/takehaya/Vinbero/issues/131)) ([1312f3f](https://github.com/takehaya/Vinbero/commit/1312f3fbd15abe314d2df4a91105684ffdecfdf4))
* **prober:** SRv6 self-probe で ECMP path の生死を検知し fast reroute する ([#128](https://github.com/takehaya/Vinbero/issues/128)) ([11f87a4](https://github.com/takehaya/Vinbero/commit/11f87a441c4a37bbfe35b7b6c37fb1f1783d6b76))
* **service-programming:** re-derive return-path outer flow label from inner flow ([#117](https://github.com/takehaya/Vinbero/issues/117)) ([55d1d7c](https://github.com/takehaya/Vinbero/commit/55d1d7cd251f164db0b57eaa12872e1a88c0259d))
* **srpolicy:** decode every weighted Segment List ([#124](https://github.com/takehaya/Vinbero/issues/124)) ([9a0be0c](https://github.com/takehaya/Vinbero/commit/9a0be0cc558d3b793ff66e629e81af1a8f784eab))
* **stats:** per-slot invocation counters for service-return behaviors ([#116](https://github.com/takehaya/Vinbero/issues/116)) ([b00a1b6](https://github.com/takehaya/Vinbero/commit/b00a1b6baf54935e0144595acb85a487e617ffc8))


### 🐛 Bug Fixes

* **bpf:** harden service programming (OCR review follow-up) ([#112](https://github.com/takehaya/Vinbero/issues/112)) ([f8f050f](https://github.com/takehaya/Vinbero/commit/f8f050f7a0ea76ad26b2e92b29ed5323a2a28c80))
* **bpf:** service programming return-path dataplane correctness (review follow-up 3) ([#114](https://github.com/takehaya/Vinbero/issues/114)) ([5337b5d](https://github.com/takehaya/Vinbero/commit/5337b5d2812ec7e82d84872d3b734026b032d32f))
* **interop:** l3vpn-2site の connected locator hack による RA 毒経路を除去する ([#132](https://github.com/takehaya/Vinbero/issues/132)) ([6b349ee](https://github.com/takehaya/Vinbero/commit/6b349ee07cfc4a3a3b29a9629badb7e83c5b4804))
* **sdk:** Go SDK の aux helper が使えない drift を直す ([#136](https://github.com/takehaya/Vinbero/issues/136)) ([e0b9f15](https://github.com/takehaya/Vinbero/commit/e0b9f15eac2188f66084035ac74b65234d6a5cf2))
* **server:** close proxy circuit lifecycle gaps from the review ([#113](https://github.com/takehaya/Vinbero/issues/113)) ([a888631](https://github.com/takehaya/Vinbero/commit/a88863109f23d7ed59129c5e8fddc39c23f47531))
* **srpolicy:** do not reuse policy ids a restart left referenced ([#120](https://github.com/takehaya/Vinbero/issues/120)) ([e63aa03](https://github.com/takehaya/Vinbero/commit/e63aa0311e1f20a68af351a2f9f27daf716aa11c))


### 📝 Documentation

* **readme:** scope the interop bullet to the CI scenarios ([#105](https://github.com/takehaya/Vinbero/issues/105)) ([748d637](https://github.com/takehaya/Vinbero/commit/748d63783e00a3c2e33030a891d67a72ab49dd22))


### 🔧 Miscellaneous Chores

* gitignore docs/plan so working notes cannot be committed ([#118](https://github.com/takehaya/Vinbero/issues/118)) ([b5fb952](https://github.com/takehaya/Vinbero/commit/b5fb952bb23172345a1870faf6c0206225b36012))

## [0.1.0](https://github.com/takehaya/Vinbero/compare/v0.0.10...v0.1.0) (2026-07-12)


### ⚠ BREAKING CHANGES

* **vrfbgp:** derive the EVPN bridge domain from the VRF bridge facet ([#98](https://github.com/takehaya/Vinbero/issues/98))

### 🎉 Features

* **bgp/evpn:** rescue early EVPN routes with an attach/bind-time loc-rib replay ([#99](https://github.com/takehaya/Vinbero/issues/99)) ([4dd96b3](https://github.com/takehaya/Vinbero/commit/4dd96b3c8807c5fe445d37e3bbd13cb9a2244a9c))
* **bpf/ecmp:** weighted ECMP path groups in the headend data plane ([#101](https://github.com/takehaya/Vinbero/issues/101)) ([54fab68](https://github.com/takehaya/Vinbero/commit/54fab689c7d198773eb090ae52876c9e58bc355b))
* **examples:** headend ECMP path-group netns example with fast-reroute demo ([#103](https://github.com/takehaya/Vinbero/issues/103)) ([84992ea](https://github.com/takehaya/Vinbero/commit/84992ea83bc7cf8f7a1a569a3f41eff16225a248))
* **vrf:** absorb the EVPN bridge-domain lifecycle into the VRF object ([#97](https://github.com/takehaya/Vinbero/issues/97)) ([7bbb672](https://github.com/takehaya/Vinbero/commit/7bbb6728850efa9808ed7b88e2b69855d7e464c3))
* **vrf:** absorb the kernel-VRF device lifecycle into the VRF object ([#95](https://github.com/takehaya/Vinbero/issues/95)) ([53f9cb2](https://github.com/takehaya/Vinbero/commit/53f9cb262a8e3b7fbce5edb3139f57575caa948d))
* **vrfbgp:** derive the EVPN bridge domain from the VRF bridge facet ([#98](https://github.com/takehaya/Vinbero/issues/98)) ([fdc0274](https://github.com/takehaya/Vinbero/commit/fdc0274ab08e5d9b9fe1aae8e1f6d81e55180726))


### 🐛 Bug Fixes

* **bpf/endpoint:** keep the End.B6 noinline boundary at five register args ([#102](https://github.com/takehaya/Vinbero/issues/102)) ([42b549b](https://github.com/takehaya/Vinbero/commit/42b549b9fdec68c88969137ea6b246d0c3915ecc))
* **netresource:** atomic state writes, error propagation, fail-closed reconcile ([#100](https://github.com/takehaya/Vinbero/issues/100)) ([21a02db](https://github.com/takehaya/Vinbero/commit/21a02db931d0cab778bcdeb249f11ecd93350006))

## [0.0.10](https://github.com/takehaya/Vinbero/compare/v0.0.9...v0.0.10) (2026-06-21)


### 🎉 Features

* **bgp/mup:** land v4src position extraction + uplink service instances into main ([#88](https://github.com/takehaya/Vinbero/issues/88) + [#89](https://github.com/takehaya/Vinbero/issues/89)) ([#90](https://github.com/takehaya/Vinbero/issues/90)) ([911ecad](https://github.com/takehaya/Vinbero/commit/911ecad4fe485fec2c1e830dc99f9afb86179391))
* **bgp/mup:** per-VRF GTP4 source-embed prefix, locator-derived SID Structure, ipv4_unicast family ([#86](https://github.com/takehaya/Vinbero/issues/86)) ([0e66a0a](https://github.com/takehaya/Vinbero/commit/0e66a0ac30caa03de06bf86aaf71b20e19454c18))
* **endpoint:** no-SRH dual-path End.M.GTP4.E / End.M.GTP6.E + macro ([#83](https://github.com/takehaya/Vinbero/issues/83)) ([b21b607](https://github.com/takehaya/Vinbero/commit/b21b607d95cc8e6c368607c3da5174608f2453c7))
* **vrf-bgp:** unified family-scoped binding with per-family RT/RD policy ([#85](https://github.com/takehaya/Vinbero/issues/85)) ([b5975ac](https://github.com/takehaya/Vinbero/commit/b5975ac3888c59066b20e7c7503a34cbc9d4ca82))
* **vrf:** promote VRF to a first-class object; fold ingress front door + MUP uplink in ([#94](https://github.com/takehaya/Vinbero/issues/94)) ([4b24119](https://github.com/takehaya/Vinbero/commit/4b2411979ce2fe156b3e541fd212c4d080569588))


### 🐛 Bug Fixes

* **bgp/mup:** pin gobgp fork tag carrying draft-01 T1ST framing + Prefix-SID behavior ([#82](https://github.com/takehaya/Vinbero/issues/82)) ([0d9407b](https://github.com/takehaya/Vinbero/commit/0d9407b664fe0b9b5062e1bb6ca7fcc66691d3ce))
* **interop-clab/mup-2site:** per-advertiser RDs, import-RT filter, RFC 9433 §6.6 source embed ([#87](https://github.com/takehaya/Vinbero/issues/87)) ([426300e](https://github.com/takehaya/Vinbero/commit/426300ee2986119b9c3d693bb346c671a51ebdd7))


### 🔧 Miscellaneous Chores

* **interop-clab:** move the license-restricted interop assets to a private overlay repo ([#92](https://github.com/takehaya/Vinbero/issues/92)) ([9e07595](https://github.com/takehaya/Vinbero/commit/9e07595216cbcb7e302174973cb8f7dcd26595d6))
* **interop-clab:** neutral overlay paths in .gitignore ([#93](https://github.com/takehaya/Vinbero/issues/93)) ([1ff91de](https://github.com/takehaya/Vinbero/commit/1ff91de02c5ff05eb81c5947f65e99c48fec29e4))

## [0.0.9](https://github.com/takehaya/Vinbero/compare/v0.0.8...v0.0.9) (2026-06-03)


### 🐛 Bug Fixes

* **release:** unify SDK staging and fix include/core packaging ([#80](https://github.com/takehaya/Vinbero/issues/80)) ([97670cb](https://github.com/takehaya/Vinbero/commit/97670cb9f4038ad32212a538f61c141f3082c370))


### 📝 Documentation

* **readme:** bump pinned install example to v0.0.8 ([#79](https://github.com/takehaya/Vinbero/issues/79)) ([2ba8a23](https://github.com/takehaya/Vinbero/commit/2ba8a237d41c945c80ae9af339eb8bb23c9e91d6))

## [0.0.8](https://github.com/takehaya/Vinbero/compare/v0.0.7...v0.0.8) (2026-06-03)


### 🐛 Bug Fixes

* **cli:** stamp vinbero CLI version from build ldflags ([#77](https://github.com/takehaya/Vinbero/issues/77)) ([2008036](https://github.com/takehaya/Vinbero/commit/200803693c02d4597acad1ce8e6d0eede106f3f2))

## [0.0.7](https://github.com/takehaya/Vinbero/compare/v0.0.6...v0.0.7) (2026-06-03)


### 🐛 Bug Fixes

* **release:** ship SDK tarball without binaries and verify goreleaser install ([#75](https://github.com/takehaya/Vinbero/issues/75)) ([278c9be](https://github.com/takehaya/Vinbero/commit/278c9be2843b7997f435a897ff69a262db2891c3))

## [0.0.6](https://github.com/takehaya/Vinbero/compare/v0.0.5...v0.0.6) (2026-06-03)


### 🐛 Bug Fixes

* **build:** pin goreleaser to v2.13.0 for Go 1.25 compatibility ([#73](https://github.com/takehaya/Vinbero/issues/73)) ([85a5c25](https://github.com/takehaya/Vinbero/commit/85a5c259ccc62a5d3dca7aa3d9b76713c6d4644f))

## [0.0.5](https://github.com/takehaya/Vinbero/compare/v0.0.4...v0.0.5) (2026-06-03)


### 🎉 Features

* **scripts:** add one-liner installer for prebuilt binaries ([#70](https://github.com/takehaya/Vinbero/issues/70)) ([bb5c1f5](https://github.com/takehaya/Vinbero/commit/bb5c1f54685b8d4757bd65d026a1d5d00912911c))


### 📝 Documentation

* **srv6-bgp:** quote Mermaid edge labels containing parens and slashes ([#71](https://github.com/takehaya/Vinbero/issues/71)) ([6499e00](https://github.com/takehaya/Vinbero/commit/6499e00506290c9aee4c47e6f9022ec00c82aa36))

## [0.0.4](https://github.com/takehaya/Vinbero/compare/v0.0.3...v0.0.4) (2026-06-03)


### 🎉 Features

* BGP SR Policy (SAFI 73) reception + color-based steering (Phase 1e-c) ([#41](https://github.com/takehaya/Vinbero/issues/41)) ([d274093](https://github.com/takehaya/Vinbero/commit/d2740930409eacff41a1663924443498116f6a99))
* **bgp:** advertise a local SR Policy into BGP via a per-policy flag ([#58](https://github.com/takehaya/Vinbero/issues/58)) ([5172274](https://github.com/takehaya/Vinbero/commit/51722749fad75ac227f0d0764a7737d46b9d0bbb))
* **bgp:** EVPN auto-advertise binding-axis + exporter hardening ([#55](https://github.com/takehaya/Vinbero/issues/55)) ([9ecd5b0](https://github.com/takehaya/Vinbero/commit/9ecd5b06cbe870c99feaab1e838efa1826eea1f2))
* **bgp:** EVPN RT2 auto-advertise (local MAC → RT2) ([#50](https://github.com/takehaya/Vinbero/issues/50)) ([8f79090](https://github.com/takehaya/Vinbero/commit/8f790900e99fa506d3dbbbe7b0b3606bacc2457c))
* **bgp:** EVPN RT3 (Inclusive Multicast / BUM) auto-advertise ([#54](https://github.com/takehaya/Vinbero/issues/54)) ([ccc2ee5](https://github.com/takehaya/Vinbero/commit/ccc2ee5030ee30212566b9d256d959adaf71d23a))
* **bgp:** EVPN RT4 (Ethernet Segment) auto-advertise ([#52](https://github.com/takehaya/Vinbero/issues/52)) ([a3a0163](https://github.com/takehaya/Vinbero/commit/a3a0163404a01eeb75020047a154036f4777223e))
* **bgp:** MupService CRUD to originate local BGP MUP routes (SAFI 85) ([#59](https://github.com/takehaya/Vinbero/issues/59)) ([7e51b90](https://github.com/takehaya/Vinbero/commit/7e51b90a156ce7c1595cb3b9f2b7148edb247eff))
* **bgp:** replay a bridge's existing FDB on enable for EVPN RT2 ([#53](https://github.com/takehaya/Vinbero/issues/53)) ([740725c](https://github.com/takehaya/Vinbero/commit/740725c80feae212686f968be6e79b1462f60811))
* **bgp:** RPC-driven VRF auto-advertise ([#49](https://github.com/takehaya/Vinbero/issues/49)) ([6c8bd1d](https://github.com/takehaya/Vinbero/commit/6c8bd1df009c9eaac0727712bb57315b94f3d156))
* **bgp:** unify advertise next-hop validation + per-service origination caps ([#60](https://github.com/takehaya/Vinbero/issues/60)) ([d8025ea](https://github.com/takehaya/Vinbero/commit/d8025ea496670e83abb0551af6278f07e7e48129))
* **bgp:** VRF-export driven automatic advertise (Phase 2a/2b) ([#48](https://github.com/takehaya/Vinbero/issues/48)) ([b21c1bf](https://github.com/takehaya/Vinbero/commit/b21c1bf2051f4e534e9e57e0aa91dcdd23b56c4f))
* EVPN over SRv6 (RFC 9252) — RT2/RT3/RT4 + multi-homing DF/split-horizon (Phase E1-E3) ([#44](https://github.com/takehaya/Vinbero/issues/44)) ([9d7bbed](https://github.com/takehaya/Vinbero/commit/9d7bbed457bb5733c8c430278991859655a08016))
* **headend:** plumb args_offset through Headendv6 so H.M.GTP6.D is usable; fix gtp6-encap ([#67](https://github.com/takehaya/Vinbero/issues/67)) ([fe270d0](https://github.com/takehaya/Vinbero/commit/fe270d0c2c8dcc297544ba53989a67f401c074e9))
* SRv6 MUP (RFC 9433 + draft-mpmz-bess-mup-safi) — BGP MUP SAFI 85 + GTP4/6 data plane + segment-discovery SID resolution ([#45](https://github.com/takehaya/Vinbero/issues/45)) ([9e0528f](https://github.com/takehaya/Vinbero/commit/9e0528fd610d3dd1d70b15979692b2a8ea79db48))


### 🐛 Bug Fixes

* **examples:** correct false-green FDB test, daemon leaks, and doc drift ([#69](https://github.com/takehaya/Vinbero/issues/69)) ([22a1112](https://github.com/takehaya/Vinbero/commit/22a1112505cb598463255b7f2eaabe93eac52691))
* **examples:** make gtp4-encap actually transform GTP-U-&gt;SRv6, add it to CI ([#65](https://github.com/takehaya/Vinbero/issues/65)) ([ae2ca8f](https://github.com/takehaya/Vinbero/commit/ae2ca8f9b0b908fa3e95286e1c57f3c230f2d0aa))
* **gobgp:** bound Session.Stop() so a wedged gobgp teardown can't hang ([#47](https://github.com/takehaya/Vinbero/issues/47)) ([682b264](https://github.com/takehaya/Vinbero/commit/682b26479b7ddb7ac8eb464ce8352ea6e525e14f))


### 📝 Documentation

* **examples:** refresh stale READMEs (netns + interop-clab) ([#62](https://github.com/takehaya/Vinbero/issues/62)) ([fb88467](https://github.com/takehaya/Vinbero/commit/fb884678d9c370f27ce9276272f56ec7f3ec6f53))
* **loadmap:** mark EVPN (RT2/3/4) as Supported ([#46](https://github.com/takehaya/Vinbero/issues/46)) ([4dfedef](https://github.com/takehaya/Vinbero/commit/4dfedef21a1b33cef8ac9cc4bb234befed31bcbf))
* **loadmap:** mark SR Policy (SAFI 73) as Supported ([#43](https://github.com/takehaya/Vinbero/issues/43)) ([1784e65](https://github.com/takehaya/Vinbero/commit/1784e65d76314b9d075bec5283455443c7b90188))


### ♻️ Code Refactoring

* **bgp:** idempotent EVPN EnableBD + shared next-hop validation ([#56](https://github.com/takehaya/Vinbero/issues/56)) ([e82d5fd](https://github.com/takehaya/Vinbero/commit/e82d5fd02a1ac1aaf58c1a3e829a14275bdc67c9))
* **bgp:** make L3VPN AddVRF idempotent on an unchanged re-bind ([#57](https://github.com/takehaya/Vinbero/issues/57)) ([30b2509](https://github.com/takehaya/Vinbero/commit/30b250908d83e31b1937118dfcc8baad6f03227d))
* **examples:** hoist test_ping_with_counter into common/test_utils.sh ([#64](https://github.com/takehaya/Vinbero/issues/64)) ([d94d6b2](https://github.com/takehaya/Vinbero/commit/d94d6b221e38ae12670dce76cd085c225a615015))

## [0.0.3](https://github.com/takehaya/Vinbero/compare/v0.0.2...v0.0.3) (2026-05-20)


### 🎉 Features

* **bgp:** integrate GoBGP for SRv6 service route exchange (Phase 1) ([#39](https://github.com/takehaya/Vinbero/issues/39)) ([00b521b](https://github.com/takehaya/Vinbero/commit/00b521b1b35d7fdc510d67f57f84312942d19860))
* **bpf:** scaffold L2 headend tail-call infrastructure (Phase 1) ([#29](https://github.com/takehaya/Vinbero/issues/29)) ([0ee3e5f](https://github.com/takehaya/Vinbero/commit/0ee3e5f573ae3c9150dc7fee8066cf65e61c9649))
* End.DT2M + EVPN multi-homing (RFC 7432/9252 Split-Horizon + DF) ([#22](https://github.com/takehaya/Vinbero/issues/22)) ([c00bcea](https://github.com/takehaya/Vinbero/commit/c00bcea7e4f9c83976473231d5b509c83ad15cb9))
* plugin SDK Phase 1c/1d — map classification + typed aux lifecycle ([#23](https://github.com/takehaya/Vinbero/issues/23)) ([8dc0f39](https://github.com/takehaya/Vinbero/commit/8dc0f392c7e019788ef7b0b69dab8f51c8c87b83))
* plugin SDK v2 + BTF-driven aux JSON + per-slot stats ([#21](https://github.com/takehaya/Vinbero/issues/21)) ([fa69f06](https://github.com/takehaya/Vinbero/commit/fa69f0606a033b49c6aba7b616cefed2391873a3))
* plugin SDK with static validator, VINBERO_PLUGIN macro, samples ([#19](https://github.com/takehaya/Vinbero/issues/19)) ([a372b7d](https://github.com/takehaya/Vinbero/commit/a372b7de900cbdbdcbdb09e403d01d544a8d2835))
* **sdk:** publish a goreleaser tarball alongside the binaries ([#24](https://github.com/takehaya/Vinbero/issues/24)) ([05decd7](https://github.com/takehaya/Vinbero/commit/05decd7c4ff2df732acd7e9a49b6595a89c09dd4))
* SRv6 L3VPN interop lab (containerlab) + RFC 9252 SID transposition fix ([#40](https://github.com/takehaya/Vinbero/issues/40)) ([bb7853e](https://github.com/takehaya/Vinbero/commit/bb7853e72d15eea85bdc5925faf6cecabd41736b))


### 🐛 Bug Fixes

* **bpf:** make src/core/srv6.h self-sufficient by including linux/in6.h ([#27](https://github.com/takehaya/Vinbero/issues/27)) ([a90767a](https://github.com/takehaya/Vinbero/commit/a90767ac6bf022247299e84d46deb48419f79c98))


### 🔧 Miscellaneous Chores

* land squashed [#25](https://github.com/takehaya/Vinbero/issues/25) and [#26](https://github.com/takehaya/Vinbero/issues/26) onto main ([#28](https://github.com/takehaya/Vinbero/issues/28)) ([70fcf1e](https://github.com/takehaya/Vinbero/commit/70fcf1e0917334e5eca2228b57c294c618d4dced))

## [0.0.2](https://github.com/takehaya/Vinbero/compare/v0.0.1...v0.0.2) (2026-04-16)


### 🎉 Features

* add config load ([019a566](https://github.com/takehaya/Vinbero/commit/019a56647e588c58bb7285bc768b9c10d2dc7104))
* add connectrpc and protobuf and mapping define ([21e2066](https://github.com/takehaya/Vinbero/commit/21e2066b8c66850436b8025d0742b88f03ba0246))
* add end behavior ([92e329d](https://github.com/takehaya/Vinbero/commit/92e329d6778e8d199fc6c29947e6de88d8d3c021))
* add end behavior ([a034107](https://github.com/takehaya/Vinbero/commit/a034107ef80caf481f81d9986a27ac5fc2490a9e))
* add NetworkResourceService and vinbero CLI ([5bc81b4](https://github.com/takehaya/Vinbero/commit/5bc81b41e231b1663a3112691282115518a0355b))
* add NetworkResourceService for VRF/Bridge management via API ([0c526e6](https://github.com/takehaya/Vinbero/commit/0c526e684f338074cb83fe72ca328b97a4d0a2c5))
* add vinbero CLI and rename daemon to vinberod ([a092ebb](https://github.com/takehaya/Vinbero/commit/a092ebb7ce86685003b20804152bd58069beefe6))
* base code ([8ed0582](https://github.com/takehaya/Vinbero/commit/8ed0582ecbfcd245a8dc1325b235743d35ed6fb3))
* implement End.B6.Insert/Encaps with Reduced SRH variants ([#13](https://github.com/takehaya/Vinbero/issues/13)) ([4d2fb36](https://github.com/takehaya/Vinbero/commit/4d2fb369232a780c77ebd01ed254a4ab6ddd0f43))
* implement End.DX2V VLAN cross-connect (RFC 8986 Sec.4.10) ([#18](https://github.com/takehaya/Vinbero/issues/18)) ([e524075](https://github.com/takehaya/Vinbero/commit/e5240750f2cd8d3c0e92eb3a59140a0515aa1310))
* implement End.X, End.T and SRv6 flavors (PSP/USP/USD) ([63fd6ee](https://github.com/takehaya/Vinbero/commit/63fd6eead2891b21c3b013036ceb81788ef15961))
* implement End.X, End.T and SRv6 flavors (PSP/USP/USD) ([493e1b2](https://github.com/takehaya/Vinbero/commit/493e1b29fbaebda89a2c0f9d87bf77e1c14a9d7e))
* implement GTP-U/SRv6 interworking functions (RFC 9433) ([#14](https://github.com/takehaya/Vinbero/issues/14)) ([3f8f310](https://github.com/takehaya/Vinbero/commit/3f8f3106a66c3f6077c31d755b69ed520e3202d6))
* pluggable XDP data plane with BPF tail call dispatch ([#16](https://github.com/takehaya/Vinbero/issues/16)) ([3ff411f](https://github.com/takehaya/Vinbero/commit/3ff411f44d5d0419657c5bf1a260ab62b8747827))
* support BUM traffic flooding via TC clone-to-self ([43e2cdf](https://github.com/takehaya/Vinbero/commit/43e2cdf594a924fd2d1562760d306d679580ffdc))
* support BUM traffic flooding via TC clone-to-self with VLAN materialization ([7caffba](https://github.com/takehaya/Vinbero/commit/7caffbab702cc3f3ba0a56cb21e172853fa58bec))
* support End.DT4/DT6/DT46, End.DT2 with Bridge Domain, FDB sync, and port VLAN ([5ac0478](https://github.com/takehaya/Vinbero/commit/5ac047830d010dd11e04e7ec9573e5c322d4897f))
* support end.dx4,dx6 ([1415d96](https://github.com/takehaya/Vinbero/commit/1415d96f930378478ea6a1bfca568cf5d3f48378))
* support H.Encaps.L2 and End.DX2 for L2VPN ([7e42331](https://github.com/takehaya/Vinbero/commit/7e42331c1025225885ac3fe66376d3655e5a52ef))
* support H.Encaps.L2 and End.DX2 for L2VPN ([44ca880](https://github.com/takehaya/Vinbero/commit/44ca880f8d277841fab575dcdad58df688a00879))
* support headend and closs connect L3 Behavior ([94292af](https://github.com/takehaya/Vinbero/commit/94292af6ce5766a5cd8e58397ba1dea590c60e6a))
* support headend prog ([609884f](https://github.com/takehaya/Vinbero/commit/609884fd25903c73c3639480c56bd895f7a36a50))


### 🐛 Bug Fixes

* add --version flag to vinbero CLI for test-runnable compatibility ([4cd7f84](https://github.com/takehaya/Vinbero/commit/4cd7f849704cddc60e44653bd2dca2cfde6c54bc))
* add onlink flag for VRF route install in end-t example ([4e6b7f6](https://github.com/takehaya/Vinbero/commit/4e6b7f625e6efc13bc1178f6ad0d10336a3ab324))
* address Copilot review feedback ([b30be21](https://github.com/takehaya/Vinbero/commit/b30be21cb3f9d844f9dd5ba43577e7d506ec784d))
* fix End.DT4/DT6 CI failures with VRF routing and rp_filter ([d79d729](https://github.com/takehaya/Vinbero/commit/d79d729d276cb7e08359d8af46a088fde142b8c5))
* match JSON indent format in headend-l2 test grep patterns ([030ee79](https://github.com/takehaya/Vinbero/commit/030ee79745dd6401a83e88cdbc243668b2afaac0))
* move --json flag before subcommand in end-dt2 test ([576592e](https://github.com/takehaya/Vinbero/commit/576592e083b7b71975ff1e59a0dac520803913cd))
* re-add IPv6 addresses after VRF enslave in end-t example ([18eda82](https://github.com/takehaya/Vinbero/commit/18eda82ce565e499e434a09a3b4906d3b51db765))
* restore direct H.Encaps.L2 for bd_id=0 (no Bridge Domain) ([1b9472e](https://github.com/takehaya/Vinbero/commit/1b9472e0ffdbedda058e940088e66ada6cc0ad95))
* update goreleaser to build both vinberod and vinbero CLI ([93423c1](https://github.com/takehaya/Vinbero/commit/93423c1bab8dcbc7ffe676ee06c1c221a8a3f838))
* upload both vinberod and vinbero binaries in CI ([983d5ab](https://github.com/takehaya/Vinbero/commit/983d5ab538e27c40ee6a69a617fde3ec4ffb359e))
* use route replace instead of add for VRF table routes in end-t example ([7c0dbf6](https://github.com/takehaya/Vinbero/commit/7c0dbf6e49dea82a6e0c33a7360e3535623a3151))


### 📝 Documentation

* add CLI section to top-level README ([5e8e62d](https://github.com/takehaya/Vinbero/commit/5e8e62d6007e61c3c9d38e28bf9d149f6e01b9d0))
* add l2l3vpn design ([0201f08](https://github.com/takehaya/Vinbero/commit/0201f0820b8aaffd86bbae864b85e2316636bf55))
* add missing READMEs and update all examples to use vinbero CLI ([70055bc](https://github.com/takehaya/Vinbero/commit/70055bc263f294f12a0fc1f1498c96d02a702c5f))
* remove tc_bum_forwarding.md from tracking ([6c949a4](https://github.com/takehaya/Vinbero/commit/6c949a4449784eca8bdf12beaa91d2cabe93db26))
* replace ASCII topology diagrams with mermaid in all READMEs ([02cbaec](https://github.com/takehaya/Vinbero/commit/02cbaec7921ca819b902601f019b417dda8f1ea3))
* rewrite BUM forwarding design doc to match final implementation ([a3830b6](https://github.com/takehaya/Vinbero/commit/a3830b6ccccadd9c42c62980416a7828011611db))
* update loadmap ([471ce43](https://github.com/takehaya/Vinbero/commit/471ce4377274fe2dba09a2a79fc9e0fe3ce8f0bc))
* update readme ([cab2214](https://github.com/takehaya/Vinbero/commit/cab221446ae3cae997c86261450da44c20776174))


### 🔧 Miscellaneous Chores

* add base bpf code ([1842641](https://github.com/takehaya/Vinbero/commit/1842641b92a02c6545f57036fe81b660af1dca94))
* add bpfload and close code ([83cfb1b](https://github.com/takehaya/Vinbero/commit/83cfb1bed6325ab8ebd210fe5c66d880218617ce))
* add headendv46 ([506f788](https://github.com/takehaya/Vinbero/commit/506f78831b76619b329c9032b25f338abc4d99e7))
* add load map ([f259dfc](https://github.com/takehaya/Vinbero/commit/f259dfca5dcb3d2b851186bfed33e90c413cc170))
* add logger pkg ([f10b392](https://github.com/takehaya/Vinbero/commit/f10b3926c1f9dd4fcfae8751ac73f894cba825c9))
* add update protobuf support ([36f7b8f](https://github.com/takehaya/Vinbero/commit/36f7b8f18931d84f4cd66cc9e9dc7b4d2feb4154))
* logo modify ([c4d39ca](https://github.com/takehaya/Vinbero/commit/c4d39ca94554097ccd215a554aaca8ab809a8db1))
* migrate logo and readme ([7606419](https://github.com/takehaya/Vinbero/commit/76064194fd45688a12b763d0c87e95bd66806010))
* modify load map ([#17](https://github.com/takehaya/Vinbero/issues/17)) ([8ac7474](https://github.com/takehaya/Vinbero/commit/8ac74742929e1630cdf8237b5905e5387ad039f2))
* replace curl with vinbero CLI in examples ([e76aa38](https://github.com/takehaya/Vinbero/commit/e76aa38441c15aec43289d35afe5cd6881805429))
* update go version ([eda87d5](https://github.com/takehaya/Vinbero/commit/eda87d530591fec46d0660918c8d3d7169d4042f))


### ♻️ Code Refactoring

* add cache and shurink v6 addr ([abe4728](https://github.com/takehaya/Vinbero/commit/abe4728af5bb9d2da3f391471c1044da0b7d7b73))
* apply make lint ([2f667cf](https://github.com/takehaya/Vinbero/commit/2f667cf27d4d82525c133884e4b876fbb43a7821))
* apply make lint ([1fde06b](https://github.com/takehaya/Vinbero/commit/1fde06b0c37451fe6eb6048c08801fbb53a34d17))
* data plane code restructuring, map optimization, and observability ([#15](https://github.com/takehaya/Vinbero/issues/15)) ([292aee1](https://github.com/takehaya/Vinbero/commit/292aee13d264ce7beb7aa42f3c6dd2b88496fb6d))
* modify loop type ([30f717d](https://github.com/takehaya/Vinbero/commit/30f717d5b349ac27a2121d67a511642e3ba6b31c))
* rename dmac CLI command to fdb ([5e0eab8](https://github.com/takehaya/Vinbero/commit/5e0eab8a105d268e8b511247d1c492aac4082976))
* rename headend ([c2b3772](https://github.com/takehaya/Vinbero/commit/c2b377229159a2efbacb4b3441d0ec23b12bc3d4))
* replace curl with vinbero CLI in all example test scripts ([12ca099](https://github.com/takehaya/Vinbero/commit/12ca09980fba253cfcb9e21276b69ff4aebc9252))
* unify test ci ([7a3d7c2](https://github.com/takehaya/Vinbero/commit/7a3d7c2352df98758ca9800f2737f4fa027ba0a6))
