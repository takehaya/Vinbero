# Changelog

## [0.2.2](https://github.com/takehaya/Vinbero/compare/v0.2.1...v0.2.2) (2027-01-01)


### 🎉 Features

* **api:** expose DF link tracking and RT4 status on Ethernet Segments ([6aed548](https://github.com/takehaya/Vinbero/commit/6aed548c1cbed2a305ba0148d89a0d70bbf72e53))
* **bgp:** track RT4 origins separately and carry the DF election community ([96a7367](https://github.com/takehaya/Vinbero/commit/96a73675e6a478f2ded4aafc9cf723e3942ccc76))
* **bpf:** derive the DF service ID from each domain and its circuits ([d4b7c15](https://github.com/takehaya/Vinbero/commit/d4b7c156b5a991b7576ee8a61ed27d11a6b0d4f2))
* **bpf:** select the DF by service ID and local rank in DT2M ([fbe7c35](https://github.com/takehaya/Vinbero/commit/fbe7c353a06ac798e6924f5b70fe2953bede6928))
* **cli:** add device list --json-array and keep the --json object ([7f3371a](https://github.com/takehaya/Vinbero/commit/7f3371aeec35fcb6e8bd1947e037dc5706406e92))
* **cli:** configure DF link tracking and show failover status ([ed247dc](https://github.com/takehaya/Vinbero/commit/ed247dc9c2afe1661639f2b6289f7c30aa08f898))
* **cli:** support JSON output for plugin lists and control-plane stats ([10429be](https://github.com/takehaya/Vinbero/commit/10429bee82590ccca1569001948ba8c360a583d9))
* **evpn:** advertise Ethernet A-D and learned segments on all-active routes ([4a29beb](https://github.com/takehaya/Vinbero/commit/4a29beb7c622e28f6a655f073cef9d7d6e82c56c))
* **evpn:** advertise Ethernet A-D and the learned segment on all-active routes ([08d36e2](https://github.com/takehaya/Vinbero/commit/08d36e2adccee7d357f19d7014c9832d18d13dea))
* **evpn:** configure the RFC DF wait and resume sole members on link return ([c6a879d](https://github.com/takehaya/Vinbero/commit/c6a879dbc1e152c460bcb13a9450bc67260b7cfc))
* **evpn:** configure the RFC DF wait and resume sole members on link return ([b3dc197](https://github.com/takehaya/Vinbero/commit/b3dc19782a4097757b406a034894c8a2c36d2383))
* **evpn:** elect a designated forwarder per bridge domain with RFC 7432 ([fcf8a22](https://github.com/takehaya/Vinbero/commit/fcf8a221435474fe2de3ce07521dc8a04ccac2c1))
* **evpn:** opt into per-domain DF election on an Ethernet Segment ([31a6105](https://github.com/takehaya/Vinbero/commit/31a610516615e9553a20ab73ae41fb464119e1a6))
* **evpn:** publish the local DF rank after RT4 wait or restart hold ([5cc4860](https://github.com/takehaya/Vinbero/commit/5cc4860c3cb9c717ff67d8a3ece1eab7169128bf))
* **vrf:** show the members the last start dropped ([3ab93e9](https://github.com/takehaya/Vinbero/commit/3ab93e9236b4e2e60909976f85e81ea755b1e2e4))
* **vrf:** warn when the config puts an interface in the members of two devices ([f22b351](https://github.com/takehaya/Vinbero/commit/f22b3513cd09a9f48563a5fa0eac47f887f7395e))
* **xdp:** choose the fallback for each empty SID or L3 headend plugin slot ([bde3d32](https://github.com/takehaya/Vinbero/commit/bde3d325605f05b4c24af1ff8f5881e20f498702))
* **xdp:** choose the fallback for each empty SID or L3 headend plugin slot ([3b27b69](https://github.com/takehaya/Vinbero/commit/3b27b69d83db7b3a775a4936bdf20dafb0a8c95b))


### 🐛 Bug Fixes

* avoid test port collisions, accept null empty_plugin_slots and clarify VRF rejoin advice ([bed42f6](https://github.com/takehaya/Vinbero/commit/bed42f62a73a8cc00f9f5edadf3f28b00a8bb300))
* **bgp:** advertise a host whose MAC another domain of the L3 VRF has ([b2d79c9](https://github.com/takehaya/Vinbero/commit/b2d79c90939a21e4d2ead45f5ce264ff8705fea7))
* **bgp:** apply unicast updates during VPN replay and free drained route indexes ([bc09d46](https://github.com/takehaya/Vinbero/commit/bc09d4693f5f71e9af7b8de33a8be6e1baf04e15))
* **bgp:** back off repeated EVPN and MUP refusals and keep the retry cooldown ([f5fcb17](https://github.com/takehaya/Vinbero/commit/f5fcb17fbe948f7a294c81b868073941a72713ca))
* **bgp:** count expired retries across MUP families in the same replay ([7315ec5](https://github.com/takehaya/Vinbero/commit/7315ec55edca01f562110307863495a1391c0b39))
* **bgp:** follow canonical peer keys and retained path counts ([faf258c](https://github.com/takehaya/Vinbero/commit/faf258ce7bcb821200d4a5e7917b5d05003b052f))
* **bgp:** keep a clean session shutdown out of the error log ([469df19](https://github.com/takehaya/Vinbero/commit/469df197cd6ef3a26bee0062a6d64c9822f7f5f6))
* **bgp:** keep locally originated routes out of global import filtering ([207f800](https://github.com/takehaya/Vinbero/commit/207f80010ad1cc4b9a0dc4b55a9acb349f5b9859))
* **bgp:** let only the first MAC-only attempt raise the takeover sequence ([e326d7d](https://github.com/takehaya/Vinbero/commit/e326d7d0266ff7088dbf3fe6033bc0bcb654ae1e))
* **bgp:** let unicast updates through during VPN replay ([e7c5e9f](https://github.com/takehaya/Vinbero/commit/e7c5e9f554d727165db932f9032d05dcc86121d5))
* **bgp:** preserve saved extended community patterns through GoBGP upgrades ([b065580](https://github.com/takehaya/Vinbero/commit/b0655806c9c500513f8a6394fd908d30733759a8))
* **bgp:** preserve wildcard matches for standard community sets and removals ([d0b6229](https://github.com/takehaya/Vinbero/commit/d0b6229753c945aa7a19aea6105ee07674cd6f9d))
* **bgp:** raise the MAC sequence only on the first takeover advertisement ([d03a7bf](https://github.com/takehaya/Vinbero/commit/d03a7bfaa2acc8881cee2353620c7fe165243753))
* **bgp:** raise the MAC-only takeover sequence when a peer advances ([9565bb6](https://github.com/takehaya/Vinbero/commit/9565bb625911a34b9f55baad687ee692198012eb))
* **bgp:** raise the MAC-only takeover sequence when a peer advances ([fc09238](https://github.com/takehaya/Vinbero/commit/fc09238c6d1400d4d814a36b95a12701e6fc729e))
* **bgp:** release unowned Ethernet Segment peers before graceful restart ([27bcba3](https://github.com/takehaya/Vinbero/commit/27bcba352097ef3b4426bb314c6637f0e356e3b7))
* **bgp:** replay refused EVPN A-D and MUP routes when a slot opens ([9d76944](https://github.com/takehaya/Vinbero/commit/9d769441addb276236ff4d79271abe5d91b6532c))
* **bgp:** replay refused EVPN A-D and MUP routes when a slot opens ([1e0f0ca](https://github.com/takehaya/Vinbero/commit/1e0f0ca086be17e35d8ff0255c52a9b7dbe61aa5))
* **bgp:** restart the capacity delay after a batch expires during replay ([126e319](https://github.com/takehaya/Vinbero/commit/126e319adbc32ae376fc407197797ac9f452b9c8))
* **bgp:** restore a quiet host's MAC+IP route when a segment peer withdraws ([eb093d9](https://github.com/takehaya/Vinbero/commit/eb093d974e793f037e8390b1ba196bd7210e1de3))
* **bgp:** restore a quiet host's MAC+IP route when a segment peer withdraws ([1cf9742](https://github.com/takehaya/Vinbero/commit/1cf974203c86e92bf732b53a89a719671c23cae5))
* **bgp:** retry quiet hosts only on a live, covered segment ([6521237](https://github.com/takehaya/Vinbero/commit/6521237f50a5c0b69ee5fca2af849e051891688f))
* **bgp:** scope EVPN MAC mobility to bridge domain route targets ([fa80ace](https://github.com/takehaya/Vinbero/commit/fa80ace877553db7b6025143f9b04c8935252a53))
* **bgp:** scope EVPN MAC mobility to bridge domain route targets ([4b510b6](https://github.com/takehaya/Vinbero/commit/4b510b6d5ef3dc854ee01e66173776380163dd54))
* **bgp:** skip pending capacity retries covered by a replay ([24a77b2](https://github.com/takehaya/Vinbero/commit/24a77b2121fe94d1a62fd64b8e9c2861c02cc43b))
* **bgp:** stop the capacity timer when replay settles the last request ([4183c8f](https://github.com/takehaya/Vinbero/commit/4183c8f39ad7a91a0283a58e58e783cc339d1941))
* **bgp:** sweep MUP sessions once per scoped replay ([7fdab09](https://github.com/takehaya/Vinbero/commit/7fdab098625cc70cfb19205de79a8b30ba49c2e1))
* **bpf:** account for invalid SRHs and preserve shared local MACs at End.DT2M ([d2cce02](https://github.com/takehaya/Vinbero/commit/d2cce02f00ecfadc4ba64ed55ae41f4a5bd44bd3))
* **bpf:** apply the End.DT2M ES filter only to Ethernet without an SRH ([99799a5](https://github.com/takehaya/Vinbero/commit/99799a5f45b47dd9c0b96a686d24e9375c50c9cc))
* **bpf:** count empty L2 and IRB headend slots in SLOT_EMPTY_DROP ([d1cc226](https://github.com/takehaya/Vinbero/commit/d1cc226a6bc0beb9bb6c69ba7d5fa779f6958dfe))
* **bpf:** count invalid End.DT2M SRHs before filtering Ethernet segments ([6727185](https://github.com/takehaya/Vinbero/commit/6727185091afeca4977706cde0d7a54f61f1236e))
* **bpf:** count the FDB again before reporting it full ([4b5e793](https://github.com/takehaya/Vinbero/commit/4b5e79312065a42618bfb3c5603790308109a58f))
* **bpf:** discard stale owner keys after a headend replacement ([a8ddf98](https://github.com/takehaya/Vinbero/commit/a8ddf987501fc1b6f7de8375a17415ed047f8dde))
* **bpf:** filter only Ethernet at End.DT2M without an SRH and count empty headend slots ([3c6d52c](https://github.com/takehaya/Vinbero/commit/3c6d52c92075c3c79ae3abbaba6402b121531cdd))
* **bpf:** keep the service SID fold within the verifier's bounds ([1e8a364](https://github.com/takehaya/Vinbero/commit/1e8a364898e3f7c09ee715dc96833f8f9997a550))
* **bpf:** keep the service SID fold within the verifier's bounds ([5ac7d8a](https://github.com/takehaya/Vinbero/commit/5ac7d8aee6c53e47784650e9ad53eefab4d4e554))
* **bpf:** preserve recent local MACs from the same segment at End.DT2M ([24f9e0c](https://github.com/takehaya/Vinbero/commit/24f9e0c5e53765976d04bb47202b36003150a182))
* **bpf:** report local sources held by static remote entries in tc mode ([3fb36e2](https://github.com/takehaya/Vinbero/commit/3fb36e2f05a7b1631a7b1e2f8449cb89e4e8a9b9))
* **bpf:** reserve headend owners first and recover interrupted map updates ([09887e3](https://github.com/takehaya/Vinbero/commit/09887e3f864307eb93fd153f5beb8d926c2d96cd))
* **bpf:** reserve IPv4 and IPv6 headend owners before publishing entries ([00623dd](https://github.com/takehaya/Vinbero/commit/00623dd25889467a22ff7942e37f6295407c1a63))
* **bpf:** reserve SID owners before dispatch and clear aux before reuse ([8d8b8d0](https://github.com/takehaya/Vinbero/commit/8d8b8d00f44496aa252c8ddea6a7d2d7ccd9dc2e))
* **bpf:** serialize ECMP owner checks with group and path updates ([b3a183f](https://github.com/takehaya/Vinbero/commit/b3a183fb0aa43e8681f60d7f7f640a1accd519c0))
* **bpf:** unpin BD peers before their owners and preserve untagged flood peers ([7b88e6d](https://github.com/takehaya/Vinbero/commit/7b88e6d36518f2df111924ddbf2f77f003c63428))
* **bpf:** warn about unowned flood peers and remove unowned unicast peers at startup ([c134f2b](https://github.com/takehaya/Vinbero/commit/c134f2bd4794dd923001505432651393630fee95))
* **bpf:** warn once when an AC disappears from the BUM devmaps ([44eb9ac](https://github.com/takehaya/Vinbero/commit/44eb9ac9b87d9b9a410b5a316d8b903bca72508b))
* **cli:** clarify when startup rejoins a dropped VRF member ([a118881](https://github.com/takehaya/Vinbero/commit/a1188818c44dd275e26229ccc6383a6f0a20a80c))
* **cli:** keep MUP columns in place when SID or route targets are absent ([353dff8](https://github.com/takehaya/Vinbero/commit/353dff8b5da2ee78bc19b36aee1f209ddc009001))
* **cli:** name the installed vinbero command in messages and log warnings ([b097485](https://github.com/takehaya/Vinbero/commit/b09748531f4d99bd5e7cce958eabc92fc7f43e58))
* **cli:** print plugin aux entries as an array with --json ([9d218e0](https://github.com/takehaya/Vinbero/commit/9d218e0f8d58d8d49093794c1b70d4c519973feb))
* **cli:** report ignored options and keep owned forwarding state recoverable ([3ce1822](https://github.com/takehaya/Vinbero/commit/3ce182243257b0cddb931e86d8b58867c7d0e032))
* **cli:** share the tick interval without linking the plugin runtime ([f8827e0](https://github.com/takehaya/Vinbero/commit/f8827e018e633af5880a7c36c789266f5b7025b4))
* **cli:** show TEID length, RQI and route targets in mup list ([e39c090](https://github.com/takehaya/Vinbero/commit/e39c0905187dd1867d929d85e1cdc72178b71817))
* **cli:** warn when a behavior claim cannot be used in a VRF binding ([b7de713](https://github.com/takehaya/Vinbero/commit/b7de71311ae906ef756f5787b22c2e5cfb290fe4))
* **cli:** warn when a per-ES advertisement omits the supplied SID ([dcbbd3d](https://github.com/takehaya/Vinbero/commit/dcbbd3df2c2afe3d72e181879bb0099d1bc0ca53))
* **cli:** warn when a plugin tick interval rounds up ([adaeeba](https://github.com/takehaya/Vinbero/commit/adaeeba201252b17c76940646f798bef837e00db))
* **cni:** check the host veth by ifindex before L2 teardown ([f6805cf](https://github.com/takehaya/Vinbero/commit/f6805cf0615b0f9a5b9879a88853e92901d49c71))
* **cni:** check the host veth by ifindex before L2 teardown ([b553ab3](https://github.com/takehaya/Vinbero/commit/b553ab324df667286b0a4630504f8392b262e3a8))
* **config:** allow the default DF wait in programmatic configurations ([f418bc7](https://github.com/takehaya/Vinbero/commit/f418bc72032d5113e6241b6672ec18c49c813ceb))
* **config:** check empty slot keys before decoding each record ([fae0393](https://github.com/takehaya/Vinbero/commit/fae0393f4f5c6cdb7d3f6330917fa262fdfcb08c))
* **config:** treat a null empty_plugin_slots value as an empty list ([a8e0ebb](https://github.com/takehaya/Vinbero/commit/a8e0ebb8eb51b6f2c996a988c326b841ff3d92df))
* **cplane:** allow an explicit force when headend cleanup fails ([016bad2](https://github.com/takehaya/Vinbero/commit/016bad24ca4aea053e3b2694eafe1599d2e85a21))
* **cplane:** check the linked GoBGP packet codec at plugin initialization ([ec90e8b](https://github.com/takehaya/Vinbero/commit/ec90e8bef560e2c5df847195e1b3c3069249e04a))
* **cplane:** distinguish the GoBGP codec that preserves community flags ([a2a044d](https://github.com/takehaya/Vinbero/commit/a2a044d00996ddb5f403da66819f00799870aeeb))
* **cplane:** keep the registration while a plugin owns headends ([cdb539c](https://github.com/takehaya/Vinbero/commit/cdb539c4828a55021b627eb31e3be15d1b57e1a6))
* **cplane:** warn when replay drops events from the snapshot hold ([2db50d6](https://github.com/takehaya/Vinbero/commit/2db50d65ee391f95938d56a8f348383f369476ff))
* **device:** attach L2 circuits without joining a closed VRF table ([7a41a77](https://github.com/takehaya/Vinbero/commit/7a41a77973565e025ae090659d71a81474eb5077))
* **device:** leave a port's bridge and VRF device alone when attaching it ([6e019c9](https://github.com/takehaya/Vinbero/commit/6e019c90dd476927402a5236b2aaf1fa82b2dcad))
* **device:** require a live L2 circuit to skip a VRF join ([f46c108](https://github.com/takehaya/Vinbero/commit/f46c10882978f317e9ba8eb031dbe5ea795f3f12))
* **device:** restore tenant bindings before attaching XDP to a recreated port ([636a4f3](https://github.com/takehaya/Vinbero/commit/636a4f33f3b8148e4563df3cfa35a5fcc9263f69))
* **evpn:** accept returns after a peer refresh and warn on RT4 source mismatches ([1e77b9a](https://github.com/takehaya/Vinbero/commit/1e77b9a0bbb3b2933b60737629944c587d48a700))
* **evpn:** advertise a host whose circuit is unknown ([cf15376](https://github.com/takehaya/Vinbero/commit/cf15376c7cdd50e822d3ca9c85452d6132aaa89f))
* **evpn:** base manual DF history on the peers present when the write completes ([133d626](https://github.com/takehaya/Vinbero/commit/133d626858fa1cd7937f7cce069ed346b49b8bb1))
* **evpn:** check the ESI of the route released for a tc return ([ef4c875](https://github.com/takehaya/Vinbero/commit/ef4c875a125a7a5ff1a28c1add5cedb43a92e154))
* **evpn:** count peers on the original attachment after a failed segment change ([f91c7af](https://github.com/takehaya/Vinbero/commit/f91c7af62f1d1ca10b9564326f16660ce815522b))
* **evpn:** decide a host's route and segment in one table ([bad8a30](https://github.com/takehaya/Vinbero/commit/bad8a30b412982c95373bc77e432feda78ee7cab))
* **evpn:** decide the segment of a host once per MAC ([c384f8c](https://github.com/takehaya/Vinbero/commit/c384f8c091c1547cc6951ede31945c49a5c8bddf))
* **evpn:** detect missed ES link changes and retry failed RT4 updates sooner ([e809c09](https://github.com/takehaya/Vinbero/commit/e809c0950ae5ef6d19979ef6cca565ca3ffc52cb))
* **evpn:** detect missed ES link changes and retry failed RT4 updates sooner ([d8d53fc](https://github.com/takehaya/Vinbero/commit/d8d53fc5afe1f5ec7594fcf583b168717c5cbf85))
* **evpn:** discard orphaned RT4 retries without blocking the queue ([493fc49](https://github.com/takehaya/Vinbero/commit/493fc499648dbe9f6a5fab6245318f469f93663e))
* **evpn:** distinguish a missing attachment from an unreadable one on rollback ([9c787bb](https://github.com/takehaya/Vinbero/commit/9c787bbee668c7830bbece957d7ff3c685178777))
* **evpn:** distinguish failed operator writes from DF elections ([9633b69](https://github.com/takehaya/Vinbero/commit/9633b69d7cc18e9f5529660a5b199bf396d089a2))
* **evpn:** distinguish the RT4 source from the RT2 next hop ([909e524](https://github.com/takehaya/Vinbero/commit/909e524a31b1a10e17608c63f03d7567d02672fe))
* **evpn:** do not take an unknown host over from another PE ([7dd266d](https://github.com/takehaya/Vinbero/commit/7dd266d2704de37f0c0a0c843cec4571d60b68ec))
* **evpn:** drop a port's own MAC when it leaves the bridge ([609f78d](https://github.com/takehaya/Vinbero/commit/609f78d4c80f029ffa1a8ea901a6f3d953ae8381))
* **evpn:** end a host's remembered circuit with its next FDB entry ([c48fc8a](https://github.com/takehaya/Vinbero/commit/c48fc8aecffa54c1b7c407acc6970165377e43cc))
* **evpn:** evict the oldest unbacked mass withdraw mark and index departed PEs by segment ([0b6185e](https://github.com/takehaya/Vinbero/commit/0b6185e9a4e3dd32cbe3ca6c2fed097a018323a9))
* **evpn:** follow missed link identity changes on verified XDP ports ([ca41720](https://github.com/takehaya/Vinbero/commit/ca4172058cb942cf9f61da346fe3eee7cb536e2c))
* **evpn:** hand off DF when the last bridge circuit goes down ([1d972c4](https://github.com/takehaya/Vinbero/commit/1d972c40ca4b036ba70628684cc2662910317b9f))
* **evpn:** keep a restored manual DF clear of stale replacement status ([8839983](https://github.com/takehaya/Vinbero/commit/8839983a0efbc1089f4cd4d28095a5e47f2b55e9))
* **evpn:** keep a silent host on its segment while a member restarts ([21ddd82](https://github.com/takehaya/Vinbero/commit/21ddd82ac89021a8d0c8508d32e83884394d78d4))
* **evpn:** keep and retry silent hosts of auto-ESI segments ([c9ef591](https://github.com/takehaya/Vinbero/commit/c9ef591fb87c30e5555b9a76f6abaabaa8d153bb))
* **evpn:** keep mass withdraw marks for live RT2 paths and evict old history in order ([24f6aff](https://github.com/takehaya/Vinbero/commit/24f6affa29fcc1a1a54043518beea376a8b92553))
* **evpn:** keep peer election history across a failed DF rollback lookup ([4a06d22](https://github.com/takehaya/Vinbero/commit/4a06d22a82daba6116de1c9af2db06e0f63cfa8e))
* **evpn:** keep port MACs when a bridge is replaced in the same domain ([a80f655](https://github.com/takehaya/Vinbero/commit/a80f655a562020cccf58a5328e06df6c15314158))
* **evpn:** keep replacement logging armed when the saved DF wins again ([cb57ec7](https://github.com/takehaya/Vinbero/commit/cb57ec7540cf14886fd52ac8bd7af40e8642d668))
* **evpn:** keep retrying an address left to another PE beside a failed one ([4801f82](https://github.com/takehaya/Vinbero/commit/4801f828272b4ee1a52ba3f1191f3e7935cc5aa7))
* **evpn:** keep shared hosts local on automatic Ethernet Segments ([aded4db](https://github.com/takehaya/Vinbero/commit/aded4db02ecce6b8643da3cb7817b48a43d5d169))
* **evpn:** keep shared hosts local on automatic Ethernet Segments ([40a7043](https://github.com/takehaya/Vinbero/commit/40a7043385059423e65272fcefd81af05e02b460))
* **evpn:** keep the debug line for MACs learned by XDP ([5acb476](https://github.com/takehaya/Vinbero/commit/5acb476e4ad056e0cbaf61ec11181544940723f7))
* **evpn:** keep the MAC route when a neighbour is reported in a gap ([311e7be](https://github.com/takehaya/Vinbero/commit/311e7be7b9da0156377254f6f8a45b7c8057a6fe))
* **evpn:** keep the segment while the FDB names the last circuit ([4be1600](https://github.com/takehaya/Vinbero/commit/4be160037f8340afd20f783581e67e905484c77c))
* **evpn:** keep the surviving attachment when undoing a segment change fails ([93ef28f](https://github.com/takehaya/Vinbero/commit/93ef28f8e5839953d871f047ecff7d9d8c04c1c7))
* **evpn:** leave failed circuit pruning to the minute sweep ([9ccf0c0](https://github.com/takehaya/Vinbero/commit/9ccf0c01470aac8213d0a2db68d3158f5b47cb83))
* **evpn:** match the circuit domain before keeping a shared MAC local ([a207d2f](https://github.com/takehaya/Vinbero/commit/a207d2f0862790d3c915b53cd7c6369c922fcb0a))
* **evpn:** preserve DF election history when the segment lookup fails ([09862b6](https://github.com/takehaya/Vinbero/commit/09862b67325d35acdc019c6bcd03075efdfeefff))
* **evpn:** preserve DF status through a map read outage ([ed485e3](https://github.com/takehaya/Vinbero/commit/ed485e319621d42fe13266ec2162cad706827318))
* **evpn:** preserve static FDBs without managed circuits ([f63606f](https://github.com/takehaya/Vinbero/commit/f63606f7c1693e2a8adc07241bf4f388e7c02ea4))
* **evpn:** recheck queued segment reports against their circuit ([e28cee3](https://github.com/takehaya/Vinbero/commit/e28cee32d2eeb7cd020982b9814a6fc5c4e03fae))
* **evpn:** reclaim core learns when a host returns on an automatic segment ([c7c6ebf](https://github.com/takehaya/Vinbero/commit/c7c6ebf91896d44f73126e7f3f6cb5e8857a8d0a))
* **evpn:** reclaim RT2 MACs that return to the same bridge port ([0af95fc](https://github.com/takehaya/Vinbero/commit/0af95fc0028e263aff560db712094eceff23268b))
* **evpn:** reclaim RT2 MACs that return to the same bridge port ([ccd4e90](https://github.com/takehaya/Vinbero/commit/ccd4e90efd46540164359e32bb6529ceb6bd6625))
* **evpn:** report failed RT4 advertisements and the effective DF role ([deaa6c0](https://github.com/takehaya/Vinbero/commit/deaa6c0196929eedd0deccf16696fcb037520050))
* **evpn:** require a sole rank at link loss to skip DF discovery ([7a39dc4](https://github.com/takehaya/Vinbero/commit/7a39dc47a7b02ecfc6362d49a33ced45afc3822b))
* **evpn:** require a tracked circuit for immediate DF recovery ([7367dd1](https://github.com/takehaya/Vinbero/commit/7367dd1e68f0344745dd9850bc0f3b890f3b5b84))
* **evpn:** restore the prior DF status when rollback undoes an election ([d991d47](https://github.com/takehaya/Vinbero/commit/d991d47a9849f2e2b09fb6a3cf3d3f954a597e4c))
* **evpn:** retain segments across missing FDB rows ([68fa211](https://github.com/takehaya/Vinbero/commit/68fa2117aeae733dcac675b3ac7e75d43d4da4e7))
* **evpn:** retry a failed ESI rewrite after the host moved on ([9b82e80](https://github.com/takehaya/Vinbero/commit/9b82e80ab173f811f7dbb74a74784c966b1b41ab))
* **evpn:** retry failed RT4 withdrawals on the next FDB pass ([79286e2](https://github.com/takehaya/Vinbero/commit/79286e2595695ba72365aa6fa832bc641c7f9496))
* **evpn:** retry failed RT4 withdrawals on the next FDB pass ([b222b2c](https://github.com/takehaya/Vinbero/commit/b222b2ce12968f906fb4a68ca91ed78b3fe3eec6))
* **evpn:** retry hosts left to another PE every five seconds ([bcb1a88](https://github.com/takehaya/Vinbero/commit/bcb1a88d2cf70fc20c2113ba644ce98fba4f5b9b))
* **evpn:** retry legacy DF election after link changes and report committed DFs ([b6f0467](https://github.com/takehaya/Vinbero/commit/b6f0467260761adeac89332af28ce4b5adf7a2c9))
* **evpn:** retry legacy DF election on link changes and report committed DFs ([17ca2fb](https://github.com/takehaya/Vinbero/commit/17ca2fb95e5dab39bc22ce47b84ceadbf8c73ffe))
* **evpn:** stop advertising a deleted port's MAC when the bridge took its address ([2508410](https://github.com/takehaya/Vinbero/commit/250841069c6be9b7e934d688f14e9f58ef1fb2b6))
* **evpn:** stop advertising a port's MAC when it leaves the bridge and document CNI NAT exemptions ([4cabe0e](https://github.com/takehaya/Vinbero/commit/4cabe0e4b17e2e87cc771c4e5008420094e6327c))
* **evpn:** time the wait for a restarting member in the repair worker ([53ffd82](https://github.com/takehaya/Vinbero/commit/53ffd82b17226e3e9e4fdfb6028d35c71691fe76))
* **evpn:** use the surviving local PE for standalone re-election after undo fails ([13801b8](https://github.com/takehaya/Vinbero/commit/13801b862c37c348684998e83d62753b3b87c8db))
* **evpn:** withdraw all routes of a withheld host at once ([0093184](https://github.com/takehaya/Vinbero/commit/0093184cea1e09fe3a88e22cb18fa858eae93de1))
* **evpn:** withdraw RT4 when the last bridge circuit goes down ([3acdabb](https://github.com/takehaya/Vinbero/commit/3acdabbb44a7c0645108f0281d871bdf103f635f))
* **evpn:** withhold a host whose new FDB entry names a removed circuit ([b8de883](https://github.com/takehaya/Vinbero/commit/b8de883efcf854e15644038defa126ad58d156bd))
* **evpn:** yield early only to a member of the same segment ([8a4ecb0](https://github.com/takehaya/Vinbero/commit/8a4ecb019a7752c369a199448bc0c0df70aede69))
* **evpn:** yield unknown hosts while the circuit list is unavailable ([0db44ce](https://github.com/takehaya/Vinbero/commit/0db44ce3f48c5adc82b0a6e251f83e8cc6045878))
* **examples:** limit End.DT2 cleanup to its own routers and document shared namespaces ([9c4c784](https://github.com/takehaya/Vinbero/commit/9c4c784b6bacc605536b378f2cbcb4e957c24338))
* **headend:** release stale reservations and keep unowned prefixes for the operator ([4de6f65](https://github.com/takehaya/Vinbero/commit/4de6f6560604e857587d4a59fe94f7705a89216a))
* keep local BGP routes and restore tenant bindings before XDP attach ([f8a07c9](https://github.com/takehaya/Vinbero/commit/f8a07c98b51dc3d5efff0d0212be5cfb2ed4237d))
* **messages:** show how to list aux indices and when anycast can advertise ([10e568a](https://github.com/takehaya/Vinbero/commit/10e568a9eb8284494814816e75acd44a2382ea27))
* **netlinkwatch:** initialize bridge counts before rebinding or unregistering preloaded bridges ([78c8ee5](https://github.com/takehaya/Vinbero/commit/78c8ee5244ff7e23070a87f3c4b7d121779d2039))
* **netlinkwatch:** keep learned MACs across a bridge replacement ([1819e31](https://github.com/takehaya/Vinbero/commit/1819e31f0673764a830ceeacf049d09162a19405))
* **netlinkwatch:** keep learned MACs when the old bridge reports a late delete ([55a10ac](https://github.com/takehaya/Vinbero/commit/55a10ac753320f7e5fe1cc9fa29050b6348b1a0d))
* **netlinkwatch:** keep watching bridges that share a domain and limit port lookup warnings ([ad413d9](https://github.com/takehaya/Vinbero/commit/ad413d9b3e887f596b4dc7222f12f9ae53e19c71))
* **netlinkwatch:** limit port lookup warnings during bridge replacement ([83fcc31](https://github.com/takehaya/Vinbero/commit/83fcc31437d07dfa2815ae2cdff126caf52bfef1))
* **netresource:** clear dropped ports on explicit bridge member removal ([efa346d](https://github.com/takehaya/Vinbero/commit/efa346d685d3a2c021fbfe6d9ddcbb2f56a78453))
* **netresource:** do not move a port to another tenant at a start ([5c72192](https://github.com/takehaya/Vinbero/commit/5c72192559be57bda802d7fa71df9f0d7b65d5be))
* **netresource:** do not move a port to another tenant at a start ([fd9d3fc](https://github.com/takehaya/Vinbero/commit/fd9d3fc3a966078290a6c064b2da04954c73c473))
* **netresource:** leave a port out when any of its ACs is in another VRF ([3dcfa35](https://github.com/takehaya/Vinbero/commit/3dcfa357a924b80cc0e962ed70458983dd658161))
* **netresource:** leave a recorded port of another VRF out of a repeated create ([d3a6ac3](https://github.com/takehaya/Vinbero/commit/d3a6ac37ce574286beb09c02cf01dbcce08e202d))
* **netresource:** leave a recorded port of another VRF out of a repeated create ([dc70921](https://github.com/takehaya/Vinbero/commit/dc70921be18bd15a67625a38abab7dad547ec4fc))
* **netresource:** name the vrf kernel module when the kernel cannot create a VRF ([be52b36](https://github.com/takehaya/Vinbero/commit/be52b36800dafbca136b808ac6577bee8eb773e1))
* **netresource:** report no error when the retry saved a reinserted route ([7da5ece](https://github.com/takehaya/Vinbero/commit/7da5ece8545741012bc8e59a8cdfcce6e5456983))
* **netresource:** retry the startup save after the last dropped port is removed ([c6f0964](https://github.com/takehaya/Vinbero/commit/c6f0964de62e7c15b63ef85570ea374efbbbe95b))
* **netresource:** use the live VRF setting in the rejoin command ([c882824](https://github.com/takehaya/Vinbero/commit/c8828246e56643fcd7a1afafd838b02501394ebc))
* **sdk:** check namespace ownership and packet counts in the counter example ([e758e52](https://github.com/takehaya/Vinbero/commit/e758e52fea6a1189cf7a32f8d484a00782d0f6e2))
* **sdk:** log the state of a replacement anycast link with a new ifindex ([b24e63c](https://github.com/takehaya/Vinbero/commit/b24e63cbea1f160b2d6b71065eb2bfa5275c1eac))
* **sdk:** log the state of an anycast link again after the link was removed ([4cdd7d3](https://github.com/takehaya/Vinbero/commit/4cdd7d3f1282826aa0aabf3b5f0855b7d0493c6a))
* **sdk:** log why the anycast controller advertises nothing on a link that is not up ([b261b7d](https://github.com/takehaya/Vinbero/commit/b261b7df5fb5ee02cf953d1d8f9f1a561d0e8f8e))
* **server:** reject empty SID and L2 headend create requests ([846b6a0](https://github.com/takehaya/Vinbero/commit/846b6a03621f663643fc822aa02b23ad059ee389))
* **server:** warn and succeed on empty SID and L2 headend creates ([fda797d](https://github.com/takehaya/Vinbero/commit/fda797de6d5acfab4300f562c34d629590df6ce7))
* **srpolicy:** keep an advertised path and its targets together when an update fails ([e8eedaf](https://github.com/takehaya/Vinbero/commit/e8eedafa060eff409b298e3f47130bec7fe91cac))
* **srpolicy:** keep the advertised path and targets together on a failed update ([b6f1ab6](https://github.com/takehaya/Vinbero/commit/b6f1ab6bd7b7b36658bebe076b487834f55aebd9))
* **state:** warn once per repeated section when loading state.json ([18b9136](https://github.com/takehaya/Vinbero/commit/18b91361c6bb51a1372df1e2e30656ef08370581))
* **vinbero:** keep watching all bridges that share a nonzero domain at startup ([33ea3dc](https://github.com/takehaya/Vinbero/commit/33ea3dcb3baa163bf3368a11172c74cf40eea45a))
* **vinbero:** skip persisted bridges with zero or duplicate domain IDs at FDB startup ([d5af2f5](https://github.com/takehaya/Vinbero/commit/d5af2f5f86e0caeda7b188f16d29668233b2f669))
* **vrf:** clear a port whose name two others swapped away ([8bc07c0](https://github.com/takehaya/Vinbero/commit/8bc07c0bd234f570dc0890e7acb383ad6f2c23ec))
* **vrf:** give the ACs on every VLAN of a port back after a second rename ([a20d186](https://github.com/takehaya/Vinbero/commit/a20d186401acc4ecb83b831814ab7b16210cd38b))
* **vrf:** honor moves by existing ACs after a policy rollback ([12202d4](https://github.com/takehaya/Vinbero/commit/12202d420f72816197be63a03edc287cb86209da))
* **vrf:** keep a former port in its tenant while either AC remains ([db9c821](https://github.com/takehaya/Vinbero/commit/db9c82171f8abbe6815e67630a9d9a79cfa3b80f))
* **vrf:** map a port again that another VRF had by an interim name ([60d2540](https://github.com/takehaya/Vinbero/commit/60d254054357128cb173be40a9eb7c8be1151b05))
* **vrf:** preserve a live port when a policy write rolls back ([ba3a736](https://github.com/takehaya/Vinbero/commit/ba3a736117aa6012d2daaf6f28f08918b4515f82))
* **vrf:** reclassify a port whose AC moved away during a reconcile ([5200c5e](https://github.com/takehaya/Vinbero/commit/5200c5ee56ec3aca2d4a7e7d42c5005bc9774b3b))
* **vrf:** reserve a recreated port while resolving its ACs ([5190248](https://github.com/takehaya/Vinbero/commit/519024810f28ebc9cef39845e761582c1c01b865))
* **vrf:** retain both ACs when port names move in separate repairs ([52d2cce](https://github.com/takehaya/Vinbero/commit/52d2cce3817602c94b15af8d1ce9bb7b3fe7dae5))
* **vrf:** wait for ingress repair when a port returns during reconciliation ([2fa9378](https://github.com/takehaya/Vinbero/commit/2fa9378063f458a4351ec6b9401941005f977e1b))
* **vrf:** warn when member lists use different names for one port ([8b67888](https://github.com/takehaya/Vinbero/commit/8b67888f6956c00998877526d53aa93659e49517))
* **xdp:** drop an undecapsulated tunnel payload only when it bounces ([156592b](https://github.com/takehaya/Vinbero/commit/156592b652b4d01de50229adc31024ff46ad2bfd))
* **xdp:** drop an undecapsulated tunnel payload only when it bounces ([94492f7](https://github.com/takehaya/Vinbero/commit/94492f7dd734d70dcb82e460bb905b77aec3047c))
* **xdp:** drop at End.M.GTP6.D only what comes straight back ([dfae722](https://github.com/takehaya/Vinbero/commit/dfae72242577e1762030f420d62f3601a3d30c1d))
* **xdp:** drop every unconverted packet in transit at End.M.GTP6.D ([0034461](https://github.com/takehaya/Vinbero/commit/00344610bd0f1e9899fd6b169e0fad8bfa20e1f2))
* **xdp:** drop non-GTP tunnel payloads in transit at End.M.GTP6.D ([2f9d0c1](https://github.com/takehaya/Vinbero/commit/2f9d0c12b72097996498bd8d139e35a6c6478ddc))
* **xdp:** drop non-GTP tunnel payloads in transit at End.M.GTP6.D ([6959db1](https://github.com/takehaya/Vinbero/commit/6959db18dd5286a5d1429fcd2f142599c952f610))
* **xdp:** drop packets that End.M.GTP6.D cannot convert only when they bounce ([7caf06a](https://github.com/takehaya/Vinbero/commit/7caf06aef1f31b4da01def8f735072f6b5ea6c74))
* **xdp:** drop routed tunnel payloads at the end of an SRH ([5c375ab](https://github.com/takehaya/Vinbero/commit/5c375ab83af922d763eb2789310d42cd96c26134))
* **xdp:** drop tunnel payloads at the end of an SRH and handle long segment lists at transit SIDs ([a4c8bda](https://github.com/takehaya/Vinbero/commit/a4c8bda6bda9cd4fee6e2cecf1f2217b2d88e137))
* **xdp:** keep End.M.GTP6.D within the stack budget ([68aed51](https://github.com/takehaya/Vinbero/commit/68aed51f55259c53f70334eb6ec8b866b8c35306))
* **xdp:** keep GTP SRH validation within stack budget ([a820019](https://github.com/takehaya/Vinbero/commit/a82001936d0415fd9f079cef148a5ded9dbb7cbd))
* **xdp:** reject malformed SRH bounds ([2df43a4](https://github.com/takehaya/Vinbero/commit/2df43a41b895991515966ec1b10d944fa127b391))
* **xdp:** share DT2 and DT2M processing across VLAN depths ([b6bb50c](https://github.com/takehaya/Vinbero/commit/b6bb50c6e39ba5cfb2a97dbb471f741d00db734f))
* **xdp:** shift a uSID without examining the SRH ([ed163f9](https://github.com/takehaya/Vinbero/commit/ed163f9586cf6522585274e7662f8c8c53075b61))
* **xdp:** validate SRH before GTP offsets ([dcc3120](https://github.com/takehaya/Vinbero/commit/dcc3120412503a0cca9eeedead03672102723a7b))
* **xdp:** validate SRH bounds on all endpoint paths ([9ca40ed](https://github.com/takehaya/Vinbero/commit/9ca40ed694b83347c2aa72d30d427a60b1c9d61b))


### ⚡ Performance Improvements

* **bgp:** check ownership only for learned MACs behind removed peers ([07e04b2](https://github.com/takehaya/Vinbero/commit/07e04b21c1eb41e3896c32c573cffc6b4d649693))
* **bgp:** check the local SR policy quota without scanning other policies ([991a36c](https://github.com/takehaya/Vinbero/commit/991a36ce09a9ec46bdb492611d8c438d101d9a48))
* **bgp:** release large receive indexes when the last route leaves ([cebe698](https://github.com/takehaya/Vinbero/commit/cebe698319017fdedfa5198a06a52ed5df2dc941))
* **bgp:** release the delivery history when the last route leaves ([167ab89](https://github.com/takehaya/Vinbero/commit/167ab892340f114153563e8722cc973dfbb1fb55))
* **bgp:** release the unicast lock before draining the kernel FIB ([3dcf927](https://github.com/takehaya/Vinbero/commit/3dcf927aa84951f5b1e37346436425fcd4872cc9))
* **bpf:** let map writers proceed during the FDB ageing walk ([91ba3c4](https://github.com/takehaya/Vinbero/commit/91ba3c442fc2b0b82642d7636e2349657614b4f6))
* **evpn:** read no FDB entry for hosts that moved or left ([a91e9cc](https://github.com/takehaya/Vinbero/commit/a91e9ccb704d3e2282756df5ec7ef6064a3fbfb0))
* **server:** reuse the sorted BGP snapshot when saving one VPN route ([a7776ec](https://github.com/takehaya/Vinbero/commit/a7776ece48f6a0abf66cf97092ab88ebe27d873d))
* shorten lock holds in FDB ageing, VPN saves and SR policy quotas ([3ec1913](https://github.com/takehaya/Vinbero/commit/3ec1913b8fdc85c92c38ab7eedc6decd76044ec2))


### 📝 Documentation

* **api:** distinguish raw aux bytes from CLI hex and check the limit in CI ([df66373](https://github.com/takehaya/Vinbero/commit/df663737c77c65d0663ec5f8ee773294a4f877ae))
* **api:** name unknown enum values and the restore order ([87042fc](https://github.com/takehaya/Vinbero/commit/87042fc9034ae17bd0c181363bbe4c442d2cdce6))
* **api:** pair RPC fields with setup and cleanup steps ([9d72a5e](https://github.com/takehaya/Vinbero/commit/9d72a5ed6aaa7b38003d4bce3150424e03bffa53))
* **api:** show RPC inputs, forwarding decisions and cleanup order ([eae1b86](https://github.com/takehaya/Vinbero/commit/eae1b86ca7739664e164893d6c8fec2527ac9e25))
* **bgp:** check for missing routes before a second graceful restart ([c8f62da](https://github.com/takehaya/Vinbero/commit/c8f62daee2c795093819c4d1c8aa280c9e0fe625))
* **bgp:** cover both unicast families in the namespace warning ([8f055c9](https://github.com/takehaya/Vinbero/commit/8f055c953a808b47e55af4ed066f4ac16b930edd))
* **bgp:** describe the separate check and add of an unclaimed MAC ([4f53183](https://github.com/takehaya/Vinbero/commit/4f531839253777d0959135454793fa93893e55d7))
* **bgp:** explain how to keep IRB route targets separate ([6c60565](https://github.com/takehaya/Vinbero/commit/6c60565abb030b1fb1f9cee72a277cd06f1abd52))
* **bgp:** state how the new GoBGP sends non-transitive and link bandwidth communities ([4db8dc1](https://github.com/takehaya/Vinbero/commit/4db8dc16ae7105907a7dd848578e3ce0dfcbe757))
* **cni:** exempt L2 bridges and BGP loopbacks from node masquerading ([e8af17a](https://github.com/takehaya/Vinbero/commit/e8af17aa639585c750c6a28af8f11ecd66914bfe))
* **cni:** show how to exempt local probes to the first SID locator ([41ac3c9](https://github.com/takehaya/Vinbero/commit/41ac3c9b0d94c6ad538eb99b7c78ab0317c01974))
* complete the first-run guides and isolate namespace example state ([98b54de](https://github.com/takehaya/Vinbero/commit/98b54de1381842a72cc9f7056f9362525a348ecd))
* correct the guides after an audit against the code ([d5dca96](https://github.com/takehaya/Vinbero/commit/d5dca96a57a31271a0544eae8f3946e12a918d70))
* correct the guides to match the code, narrow the CNI loopback exemption ([fff3007](https://github.com/takehaya/Vinbero/commit/fff30077a5a141422d87bb5bb73cdf7f6ad8ef8a))
* **cplane:** give the order for an upgrade that changes the GoBGP codec ([3227773](https://github.com/takehaya/Vinbero/commit/3227773c9de14d92dc81086df2f499a938e36c96))
* **cplane:** say which headends a plugin keeps when it is registered again after an upgrade ([5f1190a](https://github.com/takehaya/Vinbero/commit/5f1190aef622dc7ba271a12cb3df5222ad82bf5c))
* describe the bounce check for undecapsulated tunnel payloads ([5c01fea](https://github.com/takehaya/Vinbero/commit/5c01feab3d9d209d153cb81a17b227091ce35785))
* describe which unconverted packets End.M.GTP6.D drops ([b72019d](https://github.com/takehaya/Vinbero/commit/b72019db7fb00f9885a10e000715c2adae48461f))
* **design:** trace packet and route lookups and show how EVPN and plugin slots forward ([fe2a8a7](https://github.com/takehaya/Vinbero/commit/fe2a8a7a9ede94a970a161059668430e391daa1e))
* **design:** trace VPN route installation and packet forwarding ([1d01334](https://github.com/takehaya/Vinbero/commit/1d0133478c48f1e9cfa26fa439d5ae98de415b2f))
* **ecmp:** explain empty prefixes before a trigger is installed ([0194554](https://github.com/takehaya/Vinbero/commit/0194554853a9c700f19b75dd10e48fb3127829f4))
* **en:** sync and polish sdk and examples English docs ([2ec4ea1](https://github.com/takehaya/Vinbero/commit/2ec4ea1993ecb475943564f7921cfae6d2a215e0))
* **en:** sync and rewrite Part 1 intro, guides, and browser labs ([1b595b1](https://github.com/takehaya/Vinbero/commit/1b595b14d04fdda73ab8fb7c6c17bdb275f68de7))
* **en:** sync and rewrite Part 2 and Part 4 core design docs ([47ce250](https://github.com/takehaya/Vinbero/commit/47ce2507c3e935fd68714703c44316d492b6a0b9))
* **en:** sync and rewrite Part 3 plugin design docs and interactive labs ([68cbd55](https://github.com/takehaya/Vinbero/commit/68cbd55aa6049e67b7c43b4fb6c906592e646b68))
* **evpn:** align RT4 next hops with unicast encapsulation sources ([357ddf1](https://github.com/takehaya/Vinbero/commit/357ddf13dd92c547f24f93126d0f3b27843085b9))
* **evpn:** clarify circuit learning and timestamp refresh ([6405d88](https://github.com/takehaya/Vinbero/commit/6405d88ecee793e7d8afbf7913c3902aead8e81a))
* **evpn:** clarify local RT2 ties and how all ESIs affect forwarding ([2a29a94](https://github.com/takehaya/Vinbero/commit/2a29a949ade595e721fd79a79cebc4ae0b47aa0d))
* **evpn:** describe restarts and retries of silent hosts ([3dbc2bb](https://github.com/takehaya/Vinbero/commit/3dbc2bbd26d4a88711e1daadce4cdc640c8de6a4))
* **evpn:** describe the retry order and one MAC in two IRB domains ([d6976eb](https://github.com/takehaya/Vinbero/commit/d6976ebd04ff09dc9e2e8b31b80ff32a19e24131))
* **evpn:** describe unknown hosts and how to end a hold ([67a5a30](https://github.com/takehaya/Vinbero/commit/67a5a305f4c4b829ba8668204f6e8ea598c64cc7))
* **evpn:** explain DF failover on bridge link loss and recovery ([aa1011e](https://github.com/takehaya/Vinbero/commit/aa1011e97311931118f2fbaa790ea0a75edf57f4))
* **evpn:** explain DF status, replacement waits and fallback forwarding ([452bb36](https://github.com/takehaya/Vinbero/commit/452bb36e844c9771917c27082e92fa48c8dd39c9))
* **evpn:** explain how equal MAC Mobility sequences affect forwarding ([1b29432](https://github.com/takehaya/Vinbero/commit/1b29432e913d4211536a4c0b07f1b41412c473b1))
* **evpn:** explain how equal MAC Mobility sequences affect forwarding ([a788299](https://github.com/takehaya/Vinbero/commit/a788299c8863ded2ecc19c7deee9aa3891053ca7))
* **evpn:** explain return races, source warnings and option costs ([1f5cac3](https://github.com/takehaya/Vinbero/commit/1f5cac3c22bae7a097342fc9bdc05ab98285abcf))
* **evpn:** explain segment returns, PE addresses and circuit restore ([01526f0](https://github.com/takehaya/Vinbero/commit/01526f015cdb07e0259bcee69150e85dc737be86))
* **evpn:** explain VLAN zero on ports with several circuits ([eb82a5a](https://github.com/takehaya/Vinbero/commit/eb82a5a0a7c018de3903520c766483168bc528d6))
* **evpn:** explain why segment reports need a received RT2 in tc mode ([4df13da](https://github.com/takehaya/Vinbero/commit/4df13daa2f1d26a7975457194108870ce516d64f))
* **evpn:** limit the equal-sequence rule to MACs with a local entry ([6cab813](https://github.com/takehaya/Vinbero/commit/6cab8130440ad2bb9129101638d6f8620b2dd517))
* **evpn:** say that a mixed port can take hosts over ([55b9de7](https://github.com/takehaya/Vinbero/commit/55b9de7c7bf6bb211a0c5c4e6248c1a97ca4e155))
* **examples:** say when an example needs a state directory of its own ([a5bfeb4](https://github.com/takehaya/Vinbero/commit/a5bfeb417da2f4265e478771ff1027ae5745a1aa))
* **guide:** add the steps and prerequisites a first run on a fresh system lacks ([a1c8fa4](https://github.com/takehaya/Vinbero/commit/a1c8fa47f292081cf59e2c6a0a13fa2eb678e8ab))
* **guide:** clarify the build, link state and namespace setup in both books ([57f4ba4](https://github.com/takehaya/Vinbero/commit/57f4ba4b96dbfb9f3df0b0b71ffb6fc7e513d352))
* **guide:** include forwarding and VLAN setup for namespace examples ([cc1e9f0](https://github.com/takehaya/Vinbero/commit/cc1e9f050f44d5afb2a6e29459e83de2959971cd))
* **guide:** make the plugin quick start reproducible and simplify PR previews ([5a2bd9a](https://github.com/takehaya/Vinbero/commit/5a2bd9a77d5ae49b7f5ea5b66fb2ae0bd15ca703))
* **guide:** publish the bilingual plugin guide and verify Pages deployments ([09f9eba](https://github.com/takehaya/Vinbero/commit/09f9eba6a8589a61aa21246d2ae7095d2d7a4c8c))
* **guide:** walk through forwarding and plugin development in Japanese and English ([3330605](https://github.com/takehaya/Vinbero/commit/33306058c1ffd6eeabc54754a6f725900d42cea8))
* **guide:** walk through the XDP counter from build to SID cleanup ([0e33cd7](https://github.com/takehaya/Vinbero/commit/0e33cd7da923a73bbb88aa518df44e0f7666487c))
* **ja:** polish sdk and examples Japanese docs ([b86b3f3](https://github.com/takehaya/Vinbero/commit/b86b3f3bd3997393fbd457f51ccccc06f041b640))
* **ja:** restore ASCII parentheses for aux limit drift check ([81d5210](https://github.com/takehaya/Vinbero/commit/81d52109d72dee2a959198ed57691ab2f68d5d35))
* **ja:** rewrite Part 1 intro, guides, and browser labs ([a4f1217](https://github.com/takehaya/Vinbero/commit/a4f1217b2cbaf9eca82f612780704f864484ccf3))
* **ja:** rewrite Part 2 and Part 4 core design docs ([192e22b](https://github.com/takehaya/Vinbero/commit/192e22b76ce9b8cdf228391dec1571291db7524a))
* **ja:** rewrite Part 3 plugin design docs and interactive labs ([5e795a3](https://github.com/takehaya/Vinbero/commit/5e795a303fe30e03aa04c8014a03e355976b43a4))
* name the paths where a bad SRH counts elsewhere ([b5a6fd4](https://github.com/takehaya/Vinbero/commit/b5a6fd42102773258b3bba43f0c0cc743bbf1b84))
* **netlinkwatch:** clarify FDB startup registration and warning limits ([86ea1e7](https://github.com/takehaya/Vinbero/commit/86ea1e708439f9af3423192fc428034e040e802b))
* preserve the forwarding and troubleshooting guides from main ([7cb8880](https://github.com/takehaya/Vinbero/commit/7cb88809ac8468b97aa6ad4fc2c1d1cfb82b0e37))
* remove duplicate Japanese troubleshooting rows ([2dd81c7](https://github.com/takehaya/Vinbero/commit/2dd81c799c2c494dd7dc331eef219b4ffe266897))
* say what End.M.GTP6.D drops in transit ([851e1f8](https://github.com/takehaya/Vinbero/commit/851e1f8b17475272b11f68f6d2061ccb00ef93eb))
* say which SRHs and transit payloads each drop counter counts ([f65ea41](https://github.com/takehaya/Vinbero/commit/f65ea41662c15a95bce335d93ad11e0a561d968e))
* separate what a plugin keeps with and without graceful restart during a codec upgrade ([e4b4733](https://github.com/takehaya/Vinbero/commit/e4b4733586d0ca8d26c8d590b19e8987c05e7a49))
* **site:** add missing references, MUP/BGP guides, GTP-U lab and site discovery ([5fbfc11](https://github.com/takehaya/Vinbero/commit/5fbfc11f6997c413c92de4a1a1cab3e27b61ebd1))
* **site:** add missing references, MUP/BGP guides, GTP-U lab and site discovery ([df69245](https://github.com/takehaya/Vinbero/commit/df69245661357a482bf162a6f6db89104ca7f7c4))
* **site:** feature the Vinbero icon and remove the forwarding quiz ([cc4b34a](https://github.com/takehaya/Vinbero/commit/cc4b34ad55a8ca52b3116d7d7a7f8c9acbd966d8))
* **site:** feature the Vinbero icon and remove the forwarding quiz ([dd08722](https://github.com/takehaya/Vinbero/commit/dd08722939a6c22c0e45827c18cfb1231759f973))
* **site:** lead with use cases and show how a WASM observer changes EVPN logs ([32c36de](https://github.com/takehaya/Vinbero/commit/32c36de574821e9d2565c759420f15542586981c))
* **site:** lead with use cases and show how a WASM observer changes EVPN logs ([6fb05ae](https://github.com/takehaya/Vinbero/commit/6fb05aece0e0816095565dbe5e737070a3b0b4cb))
* **site:** overhaul Japanese and English documentation books ([cffafea](https://github.com/takehaya/Vinbero/commit/cffafeaa811b614c074ac8168da4911c00a475be))
* **srv6:** document malformed SRH bounds ([b0c643e](https://github.com/takehaya/Vinbero/commit/b0c643efacf3dedbb62ded0ddca25d6c220f8070))
* **srv6:** explain headend drop counters and kernel handling at SL 0 ([5eb5394](https://github.com/takehaya/Vinbero/commit/5eb53948cd9a95e743bb56e3697dede7191ce5bf))
* **state:** explain which values survive repeated state.json sections ([c19dcbd](https://github.com/takehaya/Vinbero/commit/c19dcbd73a0b104cf0d3a4ffe5d2e834151a16ae))
* **troubleshooting:** explain the verifier warning of v0.2.0 and v0.2.1 ([1f1408a](https://github.com/takehaya/Vinbero/commit/1f1408acbb4bd6a6e54f05dbd98df2463820080f))


### 🔧 Miscellaneous Chores

* **bgp:** merge origin/main and retain the updated GoBGP build requirements ([5f5eb39](https://github.com/takehaya/Vinbero/commit/5f5eb39ce366ec00d2cb40173decb586a922e5d4))
* **bgp:** merge origin/main into the capacity retry branch ([1adc2e3](https://github.com/takehaya/Vinbero/commit/1adc2e3761e3c1d2b0fb7b12f93eb3cd6d5490ed))
* **bgp:** merge origin/main into the EVPN capacity retry branch ([93259e8](https://github.com/takehaya/Vinbero/commit/93259e895eb93d695f1f85e21148a4aeccfc40c2))
* **bgp:** test the updated GoBGP fork with Go 1.26 ([dec272e](https://github.com/takehaya/Vinbero/commit/dec272efa6c889761c82729b696df95fdb143515))
* **bpf:** drop dispatch arrays from the read-only integrity list ([0ffbf11](https://github.com/takehaya/Vinbero/commit/0ffbf112f13e1102808b89c1d0b5983c89bd0a00))
* **bpf:** merge main after the DF recovery changes ([cebf5b3](https://github.com/takehaya/Vinbero/commit/cebf5b302745245871d031fca4fce2b02b8521c8))
* **bpf:** regenerate both byte orders with the IRB and L2 counters ([fc26d65](https://github.com/takehaya/Vinbero/commit/fc26d650edcabcab361754454ff1f0582dddad24))
* **bpf:** regenerate BPF objects ([7246b52](https://github.com/takehaya/Vinbero/commit/7246b52785d12aae92d9635ae98b42348480e7d5))
* **bpf:** regenerate endpoint programs for SRH and decap handling ([3f5990f](https://github.com/takehaya/Vinbero/commit/3f5990fbfde4738b50753801d51f80bbdefc73f6))
* **bpf:** regenerate final GTP objects ([a97990f](https://github.com/takehaya/Vinbero/commit/a97990f11cc2046fcfec071ba23198a79ff22abe))
* **bpf:** regenerate GTP SRH validation objects ([ccc3622](https://github.com/takehaya/Vinbero/commit/ccc36223b0a9f0f6dc5117e29995d773e417d568))
* **bpf:** regenerate objects and bindings for held report checks ([d7d03d8](https://github.com/takehaya/Vinbero/commit/d7d03d8bb880f143cc77d5bfdc97ce106ecdee69))
* **bpf:** regenerate objects and bindings for the circuit domain ([74e247c](https://github.com/takehaya/Vinbero/commit/74e247cb714bb4c2da939e48ed492f71386314a3))
* **bpf:** regenerate objects and bindings with timestamp-only throttling ([e74dd3e](https://github.com/takehaya/Vinbero/commit/e74dd3e8e0421309c2d589b9efa5283f1ba265d7))
* **bpf:** regenerate objects for automatic segment returns ([157ba75](https://github.com/takehaya/Vinbero/commit/157ba753124ced2964ae1b405e7da6ddf3cb95b8))
* **bpf:** regenerate objects for per-domain DF election ([243e5af](https://github.com/takehaya/Vinbero/commit/243e5af9b62303b4d6d108934b8c755845df453a))
* **bpf:** regenerate objects for shared host learning ([e9c8092](https://github.com/takehaya/Vinbero/commit/e9c8092431ec26791e314d8e0ecb0d5eef9bdd0f))
* **bpf:** regenerate objects for tc held MAC reports ([e8e12aa](https://github.com/takehaya/Vinbero/commit/e8e12aafcdbdaf4a74f3280c2a730ac38e10e905))
* **bpf:** regenerate objects for the End.M.GTP6.D transit drop ([638ae2f](https://github.com/takehaya/Vinbero/commit/638ae2fdcadf0613bc491fa81272aafcad9a8fcd))
* **bpf:** regenerate objects for the narrower End.M.GTP6.D drop ([61ed968](https://github.com/takehaya/Vinbero/commit/61ed968ada98cb96531f5a01b7a7f27a6c8775f1))
* **bpf:** regenerate objects for the service SID fold loop ([078dc3c](https://github.com/takehaya/Vinbero/commit/078dc3c6ee58adca453cb19407d549f80a4d99c6))
* **bpf:** regenerate SRH bounds objects ([881a92d](https://github.com/takehaya/Vinbero/commit/881a92d70f857cf744baf2796ea462908ab90d7e))
* **bpf:** regenerate SRH validation objects ([e50aa93](https://github.com/takehaya/Vinbero/commit/e50aa9342b7ec5b380e36c042a76a68baa7522bc))
* **bpf:** regenerate the BPF objects ([76aa348](https://github.com/takehaya/Vinbero/commit/76aa348751265b8d22930827324ed5733d2b4a81))
* **bpf:** regenerate the BPF objects ([4d294c0](https://github.com/takehaya/Vinbero/commit/4d294c054cc8c3f919755ee7abcf4ae0ac34213a))
* **bpf:** regenerate the XDP objects for both byte orders ([7213a4e](https://github.com/takehaya/Vinbero/commit/7213a4e49af0b5b87980fa3288f5dba7f50524fd))
* **bpf:** regenerate the XDP objects for both byte orders ([c7dd239](https://github.com/takehaya/Vinbero/commit/c7dd2397ba11ab83ad4046852f94ece1fd2d2894))
* **bpf:** regenerate the XDP objects for both byte orders ([eb7e20c](https://github.com/takehaya/Vinbero/commit/eb7e20c942d488509c70ee1ee1672cc0cdb6ba35))
* **deps:** move the GoBGP fork onto upstream 463bc5ff ([74f6a14](https://github.com/takehaya/Vinbero/commit/74f6a146e04a8170c69461064d170db21c07a6ab))
* **deps:** pin the GoBGP fork at its published commit ([eda316c](https://github.com/takehaya/Vinbero/commit/eda316cfcc68ae3b03b8b3099fba7894dbfe2686))
* **deps:** pin the GoBGP fork to v4.12.1-mup-draft01.1.g463bc5ff ([965b7ee](https://github.com/takehaya/Vinbero/commit/965b7eefc8cf57d40f0cc84f8b448d9252a52fe4))
* **docs:** merge the CNI and routing updates from main ([58eeef1](https://github.com/takehaya/Vinbero/commit/58eeef1a4e606dca94461113b635c1f9b7d10433))
* **docs:** merge the rewritten guides and keep the first-run fixes in both books ([2a7ace7](https://github.com/takehaya/Vinbero/commit/2a7ace772c77601b5d939ec19b3db5294776bb2b))
* **evpn:** merge main ([e4d0a6d](https://github.com/takehaya/Vinbero/commit/e4d0a6d9b258bfb05559cc4befb6e13da8d2299a))
* **evpn:** merge main and regenerate the API bindings ([1afd945](https://github.com/takehaya/Vinbero/commit/1afd9455a271cfd0960baf9102647b8c801bb4a8))
* **evpn:** merge main and retain the automatic and manual route guidance ([39b457c](https://github.com/takehaya/Vinbero/commit/39b457c22e93b51c0b582cd829f157a93aaf99f0))
* **evpn:** merge main before rechecking DF failover ([1eb039f](https://github.com/takehaya/Vinbero/commit/1eb039f506a0aac70172b5af932261c813a41459))
* **evpn:** merge main before revising peer history on segment writes ([f45b8ec](https://github.com/takehaya/Vinbero/commit/f45b8ec7a6d2d397e721b3485ac8eec0105601d9))
* **evpn:** merge main before settling how a host's segment is chosen ([9f6cbd4](https://github.com/takehaya/Vinbero/commit/9f6cbd4809211b20c81ecc7a5ee960b36dcefef7))
* **evpn:** merge main for capacity retries ([93ecccc](https://github.com/takehaya/Vinbero/commit/93ecccc5278510806dd8cd5e72617a7706fc1599))
* **evpn:** merge main for DF tracking and dataplane updates ([ff57db6](https://github.com/takehaya/Vinbero/commit/ff57db669196f91b9443c19c89cd0934ddcfaf09))
* **evpn:** merge main for DF updates and empty slot handling ([f6317e8](https://github.com/takehaya/Vinbero/commit/f6317e82a83648f27843bfb29c29c01227dee5eb))
* **evpn:** merge main for link tracking and equal-sequence guidance ([4d29c03](https://github.com/takehaya/Vinbero/commit/4d29c0368a730a11584d3c33c85e7d4e3484d37b))
* **evpn:** merge main into the automatic segment routes ([d6a14d8](https://github.com/takehaya/Vinbero/commit/d6a14d85b433dcfc798bda57cc016156ca042825))
* **evpn:** merge main into the DF follow-up ([b9bef66](https://github.com/takehaya/Vinbero/commit/b9bef6691734be12493676741d7b837e78d89a39))
* **evpn:** merge main into the equal-sequence documentation branch ([5db9694](https://github.com/takehaya/Vinbero/commit/5db9694e32d93a98340ee1e30bc4d6701e97d010))
* **evpn:** merge main with the RFC 7432 wait changes ([569d7c2](https://github.com/takehaya/Vinbero/commit/569d7c20a7422e05f86eef722294bdb828aa95c0))
* merge main before refining EVPN DF recovery ([f1f21a9](https://github.com/takehaya/Vinbero/commit/f1f21a914e78eca09fbb7e96ac1b8323bef0e985))
* merge main into the auto-ESI follow-ups ([12bde6e](https://github.com/takehaya/Vinbero/commit/12bde6ec95f82879ea33ec507a64a8e28af50e64))
* merge main into the auto-ESI follow-ups ([ce986fd](https://github.com/takehaya/Vinbero/commit/ce986fdd98a9ab5bc3a9825797400b855781b35d))
* merge main into the auto-ESI follow-ups ([18a0e3f](https://github.com/takehaya/Vinbero/commit/18a0e3f7e33fb024541857b1159203f5c8771892))
* merge origin/main ([ecc9e70](https://github.com/takehaya/Vinbero/commit/ecc9e7023b0e02cc7dd12554db8c4023ebca5266))
* merge origin/main ([ad38842](https://github.com/takehaya/Vinbero/commit/ad388428f481e74dafaf8dfd6c60a22fc40244f6))
* merge origin/main ([c07ee38](https://github.com/takehaya/Vinbero/commit/c07ee38b384a724b2ae896bb38814354f573c2c9))
* merge origin/main ([3b95577](https://github.com/takehaya/Vinbero/commit/3b955774c60f6b1a6d89659c7a07ab88bcbbb322))
* merge origin/main ([f775701](https://github.com/takehaya/Vinbero/commit/f77570122ef5927fb6db93204a30de747bdb3712))
* merge origin/main ([657d0d0](https://github.com/takehaya/Vinbero/commit/657d0d02846de3b02e401fab0b553369e4e93198))
* merge origin/main for the EVPN DF wait changes ([326eae5](https://github.com/takehaya/Vinbero/commit/326eae5828742b0c07a155dc2b6cfc9fe311d6ff))
* merge origin/main into chore/gobgp-fork-update ([ca9dc93](https://github.com/takehaya/Vinbero/commit/ca9dc93d7fef1cd0084d8f2e5d1fe7d2884976fd))
* merge origin/main into chore/gobgp-fork-update ([d5fe9a4](https://github.com/takehaya/Vinbero/commit/d5fe9a49734f4451553465ef5d31f1339d348098))
* merge origin/main into fix/cni-node-prep-and-port-mac ([fb486ef](https://github.com/takehaya/Vinbero/commit/fb486ef2d0fc536fc9bc3fe8bc483e4825f39c6a))
* merge origin/main into fix/evpn-rt4-withdraw-retry ([ed81628](https://github.com/takehaya/Vinbero/commit/ed81628649397e359fb1cadf34c2bc11db846c7c))
* merge origin/main into fix/evpn-rt4-withdraw-retry ([78fc43c](https://github.com/takehaya/Vinbero/commit/78fc43cc45dfea5c5b0241734d854b33995707b0))
* merge origin/main into fix/gtp6d-transit-non-gtp ([88f6108](https://github.com/takehaya/Vinbero/commit/88f6108f3d89f513bc7859e78db6efdfe854a15f))
* merge origin/main into fix/l3-owner-first ([659aecb](https://github.com/takehaya/Vinbero/commit/659aecbb3b4236a328c4639b98164e51a0ce5557))
* merge origin/main into fix/l3-owner-first ([9449020](https://github.com/takehaya/Vinbero/commit/94490201780e60c9817aad7ccbdd9000b62b14ee))
* merge origin/main into fix/srh-sl0-not-decapsulated ([b6aec3b](https://github.com/takehaya/Vinbero/commit/b6aec3bfed519071cbb36a98693d2e150e839710))
* merge origin/main into the EVPN DF wait branch ([90a6e21](https://github.com/takehaya/Vinbero/commit/90a6e21e6532666745d87637944b213b17595ea2))
* merge upstream EVPN changes before rechecking DF recovery ([f50e2ae](https://github.com/takehaya/Vinbero/commit/f50e2ae9669d45209bbbef0a9f7ad360b5780cf0))
* **merge:** integrate main before restoring device bindings ([69cb24a](https://github.com/takehaya/Vinbero/commit/69cb24a10498ddc3d61e8f1a7256fac28c580d5b))
* **merge:** integrate origin/main before leaving port masters alone ([6a75000](https://github.com/takehaya/Vinbero/commit/6a750009e2366b8132f80f4b60298be14289e9c9))
* **merge:** integrate origin/main before updating device attachment ([9df4751](https://github.com/takehaya/Vinbero/commit/9df4751109c29ee2c0936863e97ae34de1f0e537))
* **merge:** integrate the GoBGP update and exercise import rules with peer paths ([3930102](https://github.com/takehaya/Vinbero/commit/393010205d5b4e788ea014a1ac472965b9ea0af0))
* **merge:** keep the separate IRB and L2 empty slot counters from main ([652efa9](https://github.com/takehaya/Vinbero/commit/652efa91c90605c0578844988e7aeaafff989654))
* **netlinkwatch:** merge main before restoring FDB registration for shared domains ([a493292](https://github.com/takehaya/Vinbero/commit/a4932923c3108c1cf42a380c812cfed1a8127096))
* **netlinkwatch:** merge main into the FDB watcher fixes ([3e777d1](https://github.com/takehaya/Vinbero/commit/3e777d1948d359b3a6d40307c5a340c982afa625))
* **srpolicy:** merge the updated guides and BGP persistence tests from main ([8a39de3](https://github.com/takehaya/Vinbero/commit/8a39de3fe31616d001c5a0ceb54a227f9208de0a))


### ♻️ Code Refactoring

* **bgp:** drop an unreachable RT2 path ([1ae85c7](https://github.com/takehaya/Vinbero/commit/1ae85c740bea34a2d8762b4f1237274d853a1c64))
* **evpn:** keep manual DF replacement status with the segment ([09a6e10](https://github.com/takehaya/Vinbero/commit/09a6e10a2fc4cc21f1bc5525693cbd9dbb866dbb))
* **evpn:** keep manual DF status with the segment and log retry transitions ([c5064da](https://github.com/takehaya/Vinbero/commit/c5064dac18dd5839d5dd90ddfba2d51494cb86dc))
* **evpn:** keep one mark for a host that is not settled ([321ebb4](https://github.com/takehaya/Vinbero/commit/321ebb49a3771d9b8442e0ffc5c690c47fb8243a))
* **evpn:** keep ordinary timing where no segment is in the domain ([255c10c](https://github.com/takehaya/Vinbero/commit/255c10cd01dbf45844a68a025a716e2ec8599362))

## [0.2.1](https://github.com/takehaya/Vinbero/compare/v0.2.0...v0.2.1) (2026-12-28)

Upgrade if your EVPN peers run FRR before 10.7: 0.2.0 sends them a route that closes the BGP session.
Data plane programs, map layouts, API, plugin SDK and state file are the same as in 0.2.0. Replace the binaries and restart `vinberod`.

### Fixes

- **EVPN with FRR before 10.7.** Type 3 routes now carry the IPv4 BGP router ID as tunnel identifier.
  These FRR versions accept only a four-byte value and close an internal BGP session on the IPv6 address that 0.2.0 sends.
  The router ID does not need to be reachable for flooding between Vinbero PEs, which use the service SID. ([#746](https://github.com/takehaya/Vinbero/pull/746))
- **BGP sessions that go down.** The embedded GoBGP no longer changes a peer's configuration while another part of the daemon reads it. ([#752](https://github.com/takehaya/Vinbero/pull/752))
- **Graceful restart.** New routes no longer wait while `vinberod` removes what the earlier run left behind. ([#747](https://github.com/takehaya/Vinbero/pull/747))
- **SIDs and VRF deletion.** A SID created while its VRF is deleted or its bridge detached can no longer point to a device that is gone. ([#747](https://github.com/takehaya/Vinbero/pull/747))
- **CNI while `vinberod` is down.** Deleting several pods at once no longer restarts the wait of about 10 seconds for the pods after them. ([#751](https://github.com/takehaya/Vinbero/pull/751))

### New metrics

`/metrics` now shows BFD session state, received paths per neighbor and family, graceful restart phase, stale VPN paths, EVPN Type 5 paths and those waiting for a gateway, IRB host paths and SVI neighbors.
The [configuration guide](https://github.com/takehaya/Vinbero/blob/v0.2.1/docs/design/en/configuration.md#http-limits-and-metrics) lists each metric with what to check. ([#748](https://github.com/takehaya/Vinbero/pull/748))

### Other changes

- `vinberod` logs a warning when the first segment of a local SR Policy cannot be an SRv6 node. The policy is still accepted. ([#747](https://github.com/takehaya/Vinbero/pull/747))
- An interoperability test covers EVPN IRB through an FRR route reflector while `vinberod` is killed and restarted.
  FRR releases through 10.7.1 drop the SRv6 service SID when they reflect EVPN routes, so the test runs FRR's development version. ([#746](https://github.com/takehaya/Vinbero/pull/746))

## [0.2.0](https://github.com/takehaya/Vinbero/compare/v0.1.1...v0.2.0) (2026-12-28)

You can now use overlapping customer prefixes on the same router, steer traffic through compressed SRv6 paths and route between EVPN subnets.
The daemon can keep forwarding during planned restarts and restore routes and peers that you added at runtime.

### Before you upgrade from 0.1.1

- **Plan an outage even with pinning off.**
  Drain traffic and record map entries, plugin registrations and runtime configuration. Save the 0.1.1 configuration and plugin objects for rollback.
  Stop vinberod and back up `settings.state_path` (normally `/var/lib/vinbero/state.json`). Leave it in place to restore VRFs and bridges.
  With `settings.pin_maps.enabled: true`, [rebuild the pinned maps](https://github.com/takehaya/Vinbero/blob/v0.2.0/docs/design/en/persistence.md#rebuilding-pinned-maps) with 0.2.0. Even empty 0.1.1 pins are incompatible as a set.
  The error may name map flags first. Automatic migration cannot add the VRF ID to IPv4 and IPv6 headend keys.
  With pinning off, start 0.2.0 directly. In both cases, replay manually installed SIDs, headends, peers, VLAN and static FDB entries.
- **Separate instances before starting either version.**
  Give each daemon its own `settings.state_path` and `settings.pin_maps.path`.
  Another 0.2.0 instance using the same paths can fail to acquire the locks. Even with pinning off, a successful start removes old control pins at that path.
- **Rebuild XDP plugins that declare the old headend maps.**
  The standard SDK 4 headers included both declarations, even for programs that never looked up a headend.
  Registration rejects the old key types or sizes. Recompile with SDK 8 and repeat `vinbero plugin register`.
  Use `headend_v4_key` or `headend_v6_key` with a big-endian VRF ID and add 32 to the prefix length.
  The IPv4 and IPv6 keys now occupy 12 and 24 bytes respectively. For full lookups use prefix lengths 64 and 160.
  Zero-initialize `struct headend_entry`, test `flags & HEADEND_FLAG_FLOOD_EXCLUDE` and check padding in structures embedding `headend_entry`, `sid_aux_entry`, `service_ingress_entry` or `tailcall_ctx`. These types now require four-byte alignment.
  Custom objects that omit the old declarations can still register if their maps and programs pass validation. The loader matches shared map flags to the running daemon.
  Use an XDP program section such as `SEC("xdp")`. Remove initial contents for shared maps, calls to `bpf_xdp_adjust_meta` and tail calls between endpoint and headend slots.
  Remove writes to read-only maps, including the now shared `sr_policy_map`. Even `settings.validate.ro_enforce: warn` cannot override kernel protection.
- **Check which interfaces carry SRv6.**
  Only the global VRF looks up local SIDs. Keep the SRv6 uplink in VRF 0 or map it explicitly with `vinbero vrf ac-add --vrf global --interface PORT`.
  On a port with an untagged tenant circuit, an unmatched VLAN can no longer fall through to the global XDP headend.
  Map each tag explicitly with `vinbero vrf ac-add --vrf NAME --interface PORT --vlan ID`.
- **Check EVPN imports before connecting peers.**
  With no EVPN route targets on any binding, received Type 5 prefixes and eligible Type 2 host routes now enter the global VRF.
  Set the intended import targets under `bgp.vrf_bindings[].families.evpn`. Even an export-only EVPN target ends the global fallback.
  For multihoming, automatic Type 4 routes now use the segment's `--local-pe` address as originator and next hop.
  If it differs from `bgp.global.next_hop`, check the designated forwarder on every PE after the upgrade.
- **Move manual headends into the correct VRF.**
  VRF membership alone does not select a tenant headend. For untagged tenant ingress, run `vinbero vrf ac-add --vrf NAME --interface PORT`.
  Tenant traffic no longer matches global headends. Add `--vrf NAME` to `vinbero hv4 create` or `vinbero hv6 create`.
  A more specific connected prefix or local address takes precedence over an aggregate. Install an exact operator entry to override it.
- **Check VRF routing.**
  Kernel tables 253–255 in configuration or saved VRF records stop startup. Move those VRFs to dedicated tables before upgrading and update `vrfs.entries[].table_id`.
  Omit `enable_l3mdev_rule` entirely on entries without a table, even if you previously set it to false.
  On kernels with table-specific FIB lookup, managed VRFs normally get an unreachable default. Misses can stop reaching the main table.
  Set `vrfs.entries[].no_unreachable_default: true` if you need that fallback.
  With a device and attachment circuits, vinberod now restores missing l3mdev rules unless you set `enable_l3mdev_rule: false`.
- **Check what comes back after a restart.**
  BGP still requires `--bgp-enabled`. Under `bgp.global`, `auto_advertise` for redistributed prefixes and `evpn_auto_advertise` for local EVPN routes still default to false.
  With BGP enabled, vinberod now restores saved manual announcements before connecting peers, independently of those switches.
  To retire a route, use its matching withdrawal command before shutdown, such as `vinbero bgp withdraw`, `vinbero mup delete` or `vinbero sr-policy delete`.
- **Check reflected SR Policies.**
  Advertisements without route targets now carry `NO_ADVERTISE`, so a route reflector will not relay them.
  On `vinbero bgp advertise-sr-policy` or `vinbero sr-policy create --advertise`, repeat `--route-target` with each intended headend's IPv4 BGP identifier. Receivers ignore targeted policies that exclude them.
- **Check your YAML.**
  All 18 sample files from 0.1.1 load. Unknown keys, duplicate bindings for one VRF and invalid route distinguishers or targets can now stop startup.
  Keep one nonempty YAML document, remove null list items and use whole numbers for integer fields. Top-level `x-` keys can hold anchors.
  Remove stray keys and combine families under one `bgp.vrf_bindings` entry per `vrf_name`.
  Remove leading zeros from numeric route targets. If you use a four-octet ASN, check that both peers expect the full value in targets such as `70000:100`.
  Use a unicast `neighbor` address and check `bgp.locators[].behavior` for misspellings. Replace locator prefixes that can produce IPv4-mapped SIDs.
  For `bgp.peers`, use a `hold_time_sec` of 3–65535 seconds (zero selects 90) and a shorter `keepalive_sec`.
  An omitted or zero keepalive now selects one third of the hold time. Set 30 explicitly if you need the old interval and the hold time exceeds 30.
- **Check scripts that create headends and GTP SIDs.**
  Unsupported modes and missing or invalid SRv6 segments now fail validation. Use a mode for the address family and supply IPv6 SIDs in `--segments` for encapsulation.
  Set `--args-offset` to 1–7 for `H_M_GTP4_D` and 1–11 for `H_M_GTP6_D` and `END_M_GTP6_D`. Zero would overwrite the locator.
  For `END_M_GTP4_E` and `END_M_GTP6_E`, keep the trigger prefix length at or below eight times the byte offset.
- **Update generated RPC clients.**
  Four fields now distinguish omission from an explicit value. Regenerate bindings and check presence when setting `Locator.function_auto_start`, `Locator.function_auto_end`, `Vrf.enable_l3mdev_rule` and `VrfPolicy.default_deny`.
  `SidFunctionGet` now returns `NotFound` for a covering match. Request the exact prefix and read `aux_index` for a daemon-allocated plugin aux.
- **Update CLI scripts.**
  The binaries remain `vinbero` and `vinberod`. The second column of `hv4 list` and `hv6 list` is now the VRF.
  For both headend commands, list and flush default to the global VRF. Use `--all-vrfs` for every VRF or `--vrf NAME` for one tenant.
  Keep unsigned 32-bit flag values in range and remove stray arguments. Use `--yes` only to confirm a flush. Explicit `--yes=false` now fails.
  For `fdb flush`, explicit `--bd-id 0` is refused. Omit the flag only when you intend to flush every bridge domain.
  On `vrf-bgp update`, route-target flags replace only the families and directions named. Use `--rt` separately from `--import-rts` and `--export-rts`.
  To turn off default deny, pass `vinbero vrf policy --default-deny=false`. Omitting the flag preserves the setting.

Use Linux 6.6 or later with root privileges for XDP and TCX, as described in [Getting Started](https://github.com/takehaya/Vinbero/blob/v0.2.0/docs/design/en/getting_started.md).
Without table-specific FIB lookup, vinberod warns and leaves VRF tables open.

### What is new

#### uSID and C-SID

- Use NEXT-C-SID with uN, uA, uT and terminal decapsulation, including the F4816 and F3232 formats ([#150](https://github.com/takehaya/Vinbero/pull/150), [#155](https://github.com/takehaya/Vinbero/pull/155), [#488](https://github.com/takehaya/Vinbero/pull/488)).
- Use REPLACE-C-SID with End, End.X and End.T, and pack compressed paths learned over BGP ([#159](https://github.com/takehaya/Vinbero/pull/159), [#180](https://github.com/takehaya/Vinbero/pull/180), [#499](https://github.com/takehaya/Vinbero/pull/499)).
- Swap locator blocks with End.LBS and End.XLBS or bind compressed SIDs to End.B6.Encaps policies ([#166](https://github.com/takehaya/Vinbero/pull/166), [#708](https://github.com/takehaya/Vinbero/pull/708)).
- Fit more hops into an SR Policy by packing containers and folding the service SID into the last container when it fits ([#690](https://github.com/takehaya/Vinbero/pull/690), [#693](https://github.com/takehaya/Vinbero/pull/693)).
- Allocate uSID functions from a locator, by default from 0xE000–0xFDFF for 16-bit functions. Set both `function_auto_start` and `function_auto_end` to choose a range ([#181](https://github.com/takehaya/Vinbero/pull/181), [#644](https://github.com/takehaya/Vinbero/pull/644)).

#### VRF and L3VPN

- Import VPN routes and look up IPv4 and IPv6 headends separately for each ingress VRF ([#215](https://github.com/takehaya/Vinbero/pull/215), [#217](https://github.com/takehaya/Vinbero/pull/217), [#221](https://github.com/takehaya/Vinbero/pull/221)).
- Exchange SID Structure information on L3VPN routes and derive MUP argument offsets from received SID structures ([#167](https://github.com/takehaya/Vinbero/pull/167), [#252](https://github.com/takehaya/Vinbero/pull/252)).

#### EVPN and IRB

- Exchange EVPN Type 5 IP prefixes and route between subnets using symmetric or asymmetric IRB, with ARP and ND suppression on SVIs ([#486](https://github.com/takehaya/Vinbero/pull/486), [#490](https://github.com/takehaya/Vinbero/pull/490), [#500](https://github.com/takehaya/Vinbero/pull/500), [#506](https://github.com/takehaya/Vinbero/pull/506)).
- Use NEXT-C-SID service SIDs and reduced L2 encapsulation for EVPN ([#489](https://github.com/takehaya/Vinbero/pull/489)).
- Replicate broadcast, unknown unicast and multicast traffic in XDP, including native mode and ECMP underlays ([#197](https://github.com/takehaya/Vinbero/pull/197), [#198](https://github.com/takehaya/Vinbero/pull/198), [#202](https://github.com/takehaya/Vinbero/pull/202)).
- Configure up to 32 flood slots per bridge domain, with separate slots for Type 2 peers ([#236](https://github.com/takehaya/Vinbero/pull/236), [#242](https://github.com/takehaya/Vinbero/pull/242)).

#### BGP

- Manage peers at runtime, use TCP-MD5 or TCP-AO key references and monitor sessions with BFD ([#487](https://github.com/takehaya/Vinbero/pull/487)).
- Configure unnumbered sessions, peer groups and dynamic neighbors ([#501](https://github.com/takehaya/Vinbero/pull/501)).
- Apply import and export policies and restore them before accepting sessions ([#492](https://github.com/takehaya/Vinbero/pull/492)).
- Spread flows across weighted segment lists in an SR Policy ([#743](https://github.com/takehaya/Vinbero/pull/743)).

#### Control-plane plugins

- Run native or WebAssembly controllers with explicit grants, JSON configuration and plugin-defined BGP families ([#137](https://github.com/takehaya/Vinbero/pull/137), [#191](https://github.com/takehaya/Vinbero/pull/191), [#195](https://github.com/takehaya/Vinbero/pull/195), [#300](https://github.com/takehaya/Vinbero/pull/300)).
- Declare local SIDs with arguments and move traffic to a replacement before retiring the old SID ([#297](https://github.com/takehaya/Vinbero/pull/297), [#430](https://github.com/takehaya/Vinbero/pull/430)).
- Build SR Policy candidates from BGP-LS routes and declare weighted or standby headend paths with probes ([#731](https://github.com/takehaya/Vinbero/pull/731), [#732](https://github.com/takehaya/Vinbero/pull/732), [#733](https://github.com/takehaya/Vinbero/pull/733), [#739](https://github.com/takehaya/Vinbero/pull/739)).
- Observe links, routes and peers, populate private XDP maps and share values with other controllers ([#734](https://github.com/takehaya/Vinbero/pull/734), [#737](https://github.com/takehaya/Vinbero/pull/737), [#738](https://github.com/takehaya/Vinbero/pull/738), [#742](https://github.com/takehaya/Vinbero/pull/742)).

#### XDP plugins and SDK

- Restore registered XDP programs at startup ([#323](https://github.com/takehaya/Vinbero/pull/323)).
- Consume a NEXT-C-SID in a plugin and pass the remaining container on ([#714](https://github.com/takehaya/Vinbero/pull/714)).

#### CNI

- Connect pods to L3VPN VRFs or L2 bridge domains, including pods with overlapping subnets in separate VRFs ([#201](https://github.com/takehaya/Vinbero/pull/201), [#222](https://github.com/takehaya/Vinbero/pull/222), [#243](https://github.com/takehaya/Vinbero/pull/243)).
- Log ADD, DEL and CHECK operations for each attachment ([#262](https://github.com/takehaya/Vinbero/pull/262)).

#### Restart and persistence

- Keep XDP and TC attached through a graceful restart and negotiate BGP graceful restart or long-lived graceful restart with peers ([#270](https://github.com/takehaya/Vinbero/pull/270), [#274](https://github.com/takehaya/Vinbero/pull/274), [#508](https://github.com/takehaya/Vinbero/pull/508)).
- Restore runtime devices, VRF IDs, attachment circuits, bindings, L2 circuits, locators, Ethernet Segments and ingress policy ([#196](https://github.com/takehaya/Vinbero/pull/196), [#208](https://github.com/takehaya/Vinbero/pull/208), [#226](https://github.com/takehaya/Vinbero/pull/226), [#231](https://github.com/takehaya/Vinbero/pull/231), [#235](https://github.com/takehaya/Vinbero/pull/235)).
- Recover service SIDs, local SR Policies, MUP routes and operator advertisements before peers reconnect ([#483](https://github.com/takehaya/Vinbero/pull/483), [#484](https://github.com/takehaya/Vinbero/pull/484)).

#### Metrics and operation

- Scrape Prometheus metrics and inspect counters for XDP drops and fallback decisions ([#481](https://github.com/takehaya/Vinbero/pull/481), [#482](https://github.com/takehaya/Vinbero/pull/482)).
- Hold removed SID addresses out of allocation, drop packets sent to them and inspect or release holds ([#386](https://github.com/takehaya/Vinbero/pull/386), [#393](https://github.com/takehaya/Vinbero/pull/393), [#399](https://github.com/takehaya/Vinbero/pull/399)).

#### Performance

- Recheck encapsulation next hops only for route changes that cover their destinations ([#389](https://github.com/takehaya/Vinbero/pull/389), [#396](https://github.com/takehaya/Vinbero/pull/396)).
- Find matching VRF bindings by import route target ([#528](https://github.com/takehaya/Vinbero/pull/528)).
- Refill a prefix quota without scanning the waiting routes. With 100,000 routes waiting and a one-prefix limit, median withdrawal and refill time fell from 774,887 to 2,078 ns in an in-memory benchmark ([#681](https://github.com/takehaya/Vinbero/pull/681)).

### Fixes worth knowing

- XDP spends a hop when advancing the segment list and when forwarding inner IP packets at the VPN edges. Low-TTL packets can now expire at a PE ([#149](https://github.com/takehaya/Vinbero/pull/149), [#601](https://github.com/takehaya/Vinbero/pull/601)).
- A default headend route leaves Neighbor Discovery, multicast and link-local traffic to the kernel ([#465](https://github.com/takehaya/Vinbero/pull/465)).
- End.M.GTP6.D writes the IPv6 payload length in network byte order on little-endian systems ([#513](https://github.com/takehaya/Vinbero/pull/513)).
- GTP session arguments go into the last SID, and IPv6 offsets 4–7 no longer wrap to 0–3 ([#245](https://github.com/takehaya/Vinbero/pull/245), [#519](https://github.com/takehaya/Vinbero/pull/519)).
- `vinbero fdb list` uses the daemon's clock for MAC age. With a 0.1.1 daemon the new CLI shows `-` when the age is unavailable ([#433](https://github.com/takehaya/Vinbero/pull/433)).
- If the RPC port is busy, vinberod now reports the error and stops at startup ([#436](https://github.com/takehaya/Vinbero/pull/436)).

### Going back to 0.1.1

1. Back up the current state and plugin directories separately. While 0.2.0 is running, withdraw REPLACE-C-SID routes, wait for peers to discard stale advertisements and verify that the wider service prefixes are gone.
2. Delete each `END_B6_ENCAPS_NEXT` and `END_B6_ENCAPS_REPLACE` SID using `vinbero sid delete --trigger-prefix PREFIX`.
   Unregister controllers with private map grants using `vinbero plugin cplane unregister --name NAME` before removing their XDP programs.
3. Follow steps 1–5 of [Rebuilding pinned maps](https://github.com/takehaya/Vinbero/blob/v0.2.0/docs/design/en/persistence.md#rebuilding-pinned-maps) with 0.2.0 for link cleanup.
   Set `settings.graceful_restart.enabled` and `settings.graceful_restart.long_lived.enabled` to false for the cleanup start.
   Verify that the old XDP and TCX links are gone, stop the temporary daemon and verify that no BUM pins remain before removing this instance's dedicated pin directory.
4. Restore the 0.1.1 configuration. Check the original `state.json` against current devices before restoring it. Restoring it loses later changes.
   Version 0.1.1 reads only VRFs and bridges and drops newer top-level records on its next save.
   Start 0.1.1 with fresh maps, register the original plugins and replay the entries and advertisements you still need.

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
