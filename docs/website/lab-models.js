// Small, deterministic models for the documentation examples. No network I/O.
const VinberoLabs = (() => {
    'use strict';

    const routes = [
        ['blue', '10.2.0.0/16', 'fd00:100::1'],
        ['blue', '10.2.0.0/24', 'fd00:100::2'],
        ['green', '10.2.0.0/16', 'fd00:200::1'],
        ['global', '10.0.0.0/8', 'fd00:300::1'],
    ];

    function ipv4(ip) {
        const octets = ip.split('.');
        if (octets.length !== 4 || octets.some(n => !/^(0|[1-9]\d{0,2})$/.test(n) || +n > 255)) return null;
        return octets.reduce((n, octet) => n * 256 + Number(octet), 0);
    }

    // Only ordinary unicast in 10/8. No local prefix or SR Policy in this lab.
    function lookup(vrf, address, narrow) {
        const ip = ipv4(address);
        if (ip === null || ip >>> 24 !== 10) return null;
        let best = -1, length = -1;
        const rows = routes.map(([owner, prefix, sid], index) => {
            const [network, bits] = prefix.split('/');
            const enabled = narrow || bits !== '24';
            const matches = enabled && vrf === owner && (ip >>> (32 - bits)) === (ipv4(network) >>> (32 - bits));
            if (matches && +bits > length) {
                best = index;
                length = +bits;
            }
            return {owner, prefix, sid, enabled, matches};
        });
        return {rows, best};
    }

    // Three PEs with one access port each. A decapsulated frame is delivered
    // locally only. Its inner source is learned against the incoming peer.
    function send(tables, bd, from, to) {
        const fdb = tables[bd];
        fdb[from][from] = from;
        const known = to !== '*' && fdb[from][to] !== undefined;
        const peers = known ? [fdb[from][to]] : [0, 1, 2].filter(i => i !== from);
        for (const peer of peers) fdb[peer][from] = from;
        return {known, peers};
    }

    // src/core/srv6_ecmp.h: ecmp_flow_hash_v4, little-endian, unfragmented UDP
    // from 10.1.0.10 to 10.2.0.10:443. Read both ports as a single LE word.
    function flowHash(sourcePort) {
        const rol = (x, k) => (x << k) | (x >>> (32 - k));
        const ports = (0xbb01 << 16) | ((sourcePort & 255) << 8) | (sourcePort >>> 8);
        let a = 0x0a00010a + 0xdeadbeef;
        let b = 0x0a00020a + 0xdeadbeef;
        let c = (ports ^ (17 << 24)) + 0x76696e62;
        c = (c ^ b) - rol(b, 14);
        a = (a ^ c) - rol(c, 11);
        b = (b ^ a) - rol(a, 25);
        c = (c ^ b) - rol(b, 16);
        a = (a ^ c) - rol(c, 4);
        b = (b ^ a) - rol(a, 14);
        c = (c ^ b) - rol(b, 24);
        return (c >>> 0) || 1;
    }

    // A complete group with no fallback segments on the parent.
    function pick(paths, hash, failClosed) {
        const live = paths.filter(path => path.up);
        const primary = live.filter(path => path.primary);
        let pool = primary.length ? primary : live;
        if (!pool.length && !failClosed) pool = paths;
        const total = pool.reduce((sum, path) => sum + path.weight, 0);
        let offset = 0;
        const target = total ? hash % total : null;
        const ranges = pool.map(path => {
            const start = offset;
            offset += path.weight;
            return {name: path.name, start, end: offset - 1};
        });
        const selected = ranges.find(r => target <= r.end);
        return {total, target, ranges, selected: selected?.name, allDown: !live.length};
    }

    // src/headend/srv6_encaps.h: do_h_encaps_impl, L3, no TLVs.
    function encapsulate(count, reduced, inner, mtu) {
        const entries = count - Number(reduced);
        const srh = entries ? 8 + 16 * entries : 0;
        const overhead = 40 + srh;
        return {entries, srh, overhead, bytes: inner + overhead, limit: mtu - overhead};
    }

    // F3216, fixed 32-bit locator block. The last two words are a service SID.
    function container(hops, step) {
        const transit = ['b005', 'b004', 'b002'].slice(-hops);
        const remaining = transit.slice(step);
        const active = [...remaining, 'b003', 'd004'];
        const words = ['fd00', 'aaaa', ...active];
        return {
            address: words.join(':') + (words.length === 7 ? ':0' : '::'),
            words: words.concat(Array(8 - words.length).fill('0000')),
            terminal: !remaining.length,
        };
    }

    // Two runs of plugin-counter in the same endpoint slot. Replacing the
    // object creates a new private map but keeps slot stats and the SID's aux.
    function counter(stage, increment, requests) {
        const registered = stage >= 1 && stage < 7;
        const bound = stage >= 2 && stage < 6;
        const replacement = stage >= 4;
        const step = increment || 1;
        const delta = replacement ? Math.min(step, 4) : step;
        const sent = stage >= 5 ? 2 : stage >= 3 ? 1 : 0;
        return {
            registered, bound, replacement, delta, packets: sent * requests,
            total: registered ? (stage === 3 || stage >= 5 ? requests * delta : 0) : null,
        };
    }

    // PE1 always uses fd00:100:: as the outer source. EncodeEndpointAux
    // masks the prefix before copying it to bytes 16–31, in network order.
    const prefixes = ['fd00:100::/128', 'fd00:100::bad/128', 'fd00:100::bad/64'];
    function sourcePolicy(option, replyRoute) {
        const [address, length] = prefixes[option].split('/');
        const source = [0xfd, 0, 1, 0, ...Array(12).fill(0)];
        const network = source.slice();
        if (address.endsWith('bad')) network.splice(14, 2, 0x0b, 0xad);
        const aux = new Uint8Array(32);
        aux[0] = 1;
        aux[8] = +length;
        for (let i = 0; i < 16; i++) {
            if (i * 8 < +length) aux[i + 16] = network[i];
        }
        const allowed = source.every((byte, i) => i * 8 >= +length || byte === aux[i + 16]);
        return {aux, allowed, reply: allowed && replyRoute};
    }

    // Keep the precedence of cplanePluginStateLabel in pkg/cli/cmd_cplane_plugin.go.
    // Restore failures have no STATE column. They live in a separate array.
    function pluginState(p) {
        if (p.dead) return 'stopped';
        if (p.cleanup_pending) return 'cleanup-pending';
        if (p.input_fault) return 'input-incomplete';
        if (p.input != null && !p.input_ready) return 'replaying';
        return 'running';
    }

    // Read only the fields needed by the exercise. Never infer a healthy
    // plugin from a partial response, such as the array returned by list.
    function pluginRows(snapshot) {
        const named = p => typeof p?.name === 'string' && p.name.trim().length > 0;
        const valid = p => named(p) && typeof p.dead === 'boolean' &&
            typeof p.cleanup_pending === 'boolean' && typeof p.input_fault === 'string' &&
            typeof p.input_ready === 'boolean' &&
            (p.input === undefined || (p.input && typeof p.input === 'object' && !Array.isArray(p.input)));
        if (!Array.isArray(snapshot?.plugins) || !snapshot.plugins.every(valid) ||
            !Array.isArray(snapshot.unrestored) ||
            !snapshot.unrestored.every(p => named(p) && typeof p.reason === 'string')) return null;
        return [
            ...snapshot.plugins.map(p => ({plugin: p, state: pluginState(p)})),
            ...snapshot.unrestored.map(p => ({plugin: p, state: 'unrestored'})),
        ];
    }

    return {pluginRows, lookup, send, flowHash, pick, encapsulate, container, counter, prefixes, sourcePolicy};
})();
