// Progressive enhancement. The worked examples remain readable in Markdown.
(() => {
    'use strict';
    const ja = document.documentElement.lang === 'ja';
    const t = (jp, en) => ja ? jp : en;
    const models = VinberoLabs;
    const cities = [t('東京', 'Tokyo'), t('大阪', 'Osaka'), t('福岡', 'Fukuoka')];
    const letters = ['A', 'B', 'C'];
    const button = (key, name, value) =>
        `<button type="button" data-${key}="${value}">${name}</button>`;
    const radios = (name, options, selected = 0) =>
        `<div class="options">${options.map((text, i) =>
            `<label><input type="radio" name="${name}" value="${i}" ${i === selected ? 'checked' : ''}><span>${text}</span></label>`
        ).join('')}</div>`;
    const field = (name, text, value, min, max) =>
        `<label>${text}<input type="number" name="${name}" value="${value}" min="${min}" max="${max}" required></label>`;
    const check = (name, text, checked = false) =>
        `<label class="switch"><input type="checkbox" name="${name}" ${checked ? 'checked' : ''}>${text}</label>`;
    const metrics = pairs => `<div class="metrics">${pairs.map(([label, value]) =>
        `<div><small>${label}</small><strong>${value}</strong></div>`).join('')}</div>`;
    const note = msg => `<p class="finding">${msg}</p>`;
    const error = msg => `<p class="invalid">${msg}</p>`;

    function vrf(form, show) {
        const names = ['blue', 'green', 'global'];
        form.innerHTML = `
            <div class="controls">
                <fieldset><legend>${t('入口の VRF', 'Ingress VRF')}</legend>${radios('vrf', names)}</fieldset>
                <label>${t('IPv4 宛先（10.0.0.0/8）', 'IPv4 destination in 10.0.0.0/8')}
                    <input type="text" name="ip" inputmode="decimal" maxlength="15" value="10.2.0.10" spellcheck="false">
                </label>
            </div>
            <div class="presets">${['10.2.0.10', '10.2.9.10', '10.9.0.10'].map(ip => button('ip', ip, ip)).join('')}</div>
            ${check('narrow', t('blue の /24 経路を有効にする', 'Enable the /24 route in blue'), true)}`;
        const v = form.elements;
        function render() {
            const result = models.lookup(names[v.vrf.value], v.ip.value.trim(), v.narrow.checked);
            v.ip.setAttribute('aria-invalid', !result);
            if (!result) return show(error(t('10 で始まる IPv4 アドレスを入力してください。', 'Enter an IPv4 address starting with 10.')));
            const {rows, best} = result;
            const hit = rows[best];
            show(`<table><thead><tr><th>VRF</th><th>Prefix</th><th>SID</th><th>${t('判定', 'Match')}</th></tr></thead>
                <tbody>${rows.map((row, i) => {
                    const why = !row.enabled ? t('無効', 'Disabled') :
                        row.owner !== names[v.vrf.value] ? t('別の VRF', 'Other VRF') :
                        i === best ? t('採用', 'Selected') : row.matches ? t('より短い', 'Shorter') : t('不一致', 'Miss');
                    return `<tr class="${i === best ? 'winner' : ''}"><td>${row.owner}</td><td>${row.prefix}</td><td>${row.sid}</td><td>${why}</td></tr>`;
                }).join('')}</tbody></table>` + (hit ?
                note(t(`最長一致は <b>${hit.prefix}</b> です。外側の IPv6 宛先は <b>${hit.sid}</b> になります。`,
                    `The longest match is <b>${hit.prefix}</b>. The outer IPv6 destination is <b>${hit.sid}</b>.`)) :
                note(t('一致なし。<b>XDP_PASS</b> で Linux に渡します。global の headend 表は引き直しません。',
                    'No match. <b>XDP_PASS</b> hands the packet to Linux without trying the global headend table.'))));
        }
        form.addEventListener('click', e => {
            if (!e.target.dataset.ip) return;
            v.ip.value = e.target.dataset.ip;
            render();
        });
        return render;
    }

    function mac(form, show) {
        const empty = () => ({100: [{}, {}, {}], 200: [{}, {}, {}]});
        let tables = empty(), last = {};
        const addresses = ['02:00:00:00:00:0a', '02:00:00:00:00:0b', '02:00:00:00:00:0c'];
        const cases = [[0, 1], [1, 0], [0, 2], [0, '*']];
        form.innerHTML = `
            <fieldset><legend>${t('ブリッジドメイン', 'Bridge domain')}</legend>
                ${radios('bd', ['BD 100', 'BD 200'])}</fieldset>
            <div class="senders">${cases.map(([src, dst], i) => button('frame',
                dst === '*' ? t('A から全体へ', 'Broadcast from A') :
                t(`${letters[src]} から ${letters[dst]} へ`, `${letters[src]} to ${letters[dst]}`), i)).join('')}</div>`;
        const bd = () => form.elements.bd.value === '0' ? 100 : 200;
        function render() {
            const table = tables[bd()];
            const active = last[bd()];
            const stations = cities.map((city, i) => {
                const tx = active?.from === i;
                const rx = active?.peers.includes(i);
                const tag = tx ? t('送信', 'Sent') : rx ? t('受信', 'Received') : t('待機', 'Idle');
                return `<div class="${tx ? 'tx' : rx ? 'rx' : ''}"><i class="fa fa-server" aria-hidden="true"></i>
                    <b>${city} · ${letters[i]}</b><small>${tag}</small></div>`;
            }).join('');
            const rows = letters.map((l, i) => `<tr><th>${l}<small>${addresses[i]}</small></th>${table.map((fdb, j) =>
                `<td class="${fdb[i] !== undefined ? 'winner' : ''}">${fdb[i] === undefined ? '—' :
                    i === j ? t('直結', 'Local') : cities[i]}</td>`).join('')}</tr>`).join('');
            const caption = t(`BD ${bd()} の MAC アドレス表（各列はその拠点の FDB）`, `BD ${bd()} · One FDB per site`);
            let message = t('「A から B へ」で最初のフレームを送ってください。','Send the first frame with “A to B”.');
            if (active) {
                const reason = active.to === '*' ? t('ブロードキャスト', 'Broadcast') :
                    active.known ? t('宛先を学習済み', 'Known unicast') : t('宛先が未学習', 'Unknown unicast');
                message = t(`${reason}。対向 PE へのコピーは <b>${active.peers.length} 個</b>。受信した PE は送信元 ${letters[active.from]} の場所を学習します。`,
                    `${reason}. <b>${active.peers.length} remote ${active.peers.length === 1 ? 'copy' : 'copies'}</b>. The receiving PEs learn the location of ${letters[active.from]}.`);
            }
            show(`<div class="stations">${stations}</div>` + note(message) +
                `<table class="fdb"><caption>${caption}</caption><thead><tr><th>MAC</th>${cities.map(c => `<th>${c}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table>`);
        }
        form.addEventListener('click', e => {
            const frame = cases[e.target.dataset.frame];
            if (!frame) return;
            const [from, to] = frame;
            last[bd()] = {from, to, ...models.send(tables, bd(), from, to)};
            render();
        });
        form.addEventListener('reset', () => { tables = empty(); last = {}; });
        return render;
    }

    function ecmp(form, show) {
        form.innerHTML = `
            <div class="controls">${field('port', t('UDP 送信元ポート', 'UDP source port'), 49152, 1, 65535)}
                <fieldset><legend>${t('経路の優先順位', 'Path priority')}</legend>
                ${radios('policy', [t('同順位', 'Equal priority'), t('C は予備', 'C as backup')])}</fieldset>
            </div>
            <div class="paths">${letters.map((l, i) => `<div>
                ${check('up' + l, t(`経路 ${l} 稼働`, `Path ${l} up`), true)}
                ${field('weight' + l, t(l + ' の重み', 'Weight of ' + l), [2, 1, 1][i], 1, 8)}
            </div>`).join('')}</div>
            ${check('closed', t('全経路が停止扱いなら破棄する（plugin）', 'Drop when all paths are marked down (plugin)'))}`;
        const v = form.elements;
        return () => {
            if (!form.checkValidity()) return show(error(t('ポートは 1～65535、重みは 1～8 の整数で指定してください。', 'Use port 1–65535 and integer weights from 1 to 8.')));
            const paths = letters.map(name => ({name, up: v['up' + name].checked,
                primary: v.policy.value === '1' && name !== 'C', weight: +v['weight' + name].value}));
            const hash = models.flowHash(+v.port.value);
            const {total, target, selected, ranges, allDown} = models.pick(paths, hash, v.closed.checked);
            const cells = ranges.flatMap(r => Array.from({length: r.end - r.start + 1}, (_, i) =>
                `<span class="path-${r.name} ${r.start + i === target ? 'picked' : ''}">${r.name}<small>${r.start + i}</small></span>`));
            let why = allDown ? t('全停止のため、通常設定では全経路を再び候補にします。', 'All paths are marked down. The default policy uses the entire group again.') :
                t('候補の重みの合計でハッシュ値を割り、余りに対応する経路を使います。', 'The hash modulo the sum of eligible weights picks a path.');
            if (!selected) why = t('候補がなく、親の代替 SID もないため破棄します。カウンタは ECMP_DEAD_DROP です。',
                'No eligible path and no fallback SID. The packet is dropped and counted in ECMP_DEAD_DROP.');
            show(metrics([[t('フローハッシュ', 'Flow hash'), hash], [t('余り', 'Remainder'), total ? `% ${total} = ${target}` : '—'],
                [t('選択結果', 'Selection'), selected || 'DROP']]) +
                `<div class="slots">${cells.join('')}</div>` + note(why));
        };
    }

    function mtu(form, show) {
        form.innerHTML = `<div class="controls">
            ${field('mtu', t('経路 MTU（B）', 'Path MTU (B)'), 1500, 1280, 9000)}
            ${field('inner', t('内側の IPv4（B）', 'Inner IPv4 (B)'), 1430, 20, 9000)}
            ${field('count', t('SID 数', 'SID count'), 2, 1, 10)}</div>`;
        return () => {
            const v = form.elements;
            if (!form.checkValidity()) return show(error(t('MTU は 1280～9000、IPv4 は 20～9000、SID 数は 1～10 の整数で指定してください。',
                'Use integers. MTU 1280–9000, IPv4 size 20–9000 and SID count 1–10.')));
            const [mtu, inner, count] = [+v.mtu.value, +v.inner.value, +v.count.value];
            const full = models.encapsulate(count, false, inner, mtu);
            const red = models.encapsulate(count, true, inner, mtu);
            const row = (name, result) => {
                const diff = result.limit - inner;
                const fit = diff >= 0 ? t(`残り ${diff} B`, `${diff} B free`) : t(`${-diff} B 超過`, `${-diff} B over`);
                return `<div class="measure">
                    <div><b>${name}</b><strong>${result.bytes} B</strong><span class="${diff >= 0 ? 'fit' : 'over'}">${fit}</span></div>
                    <div class="ruler" aria-hidden="true"><i style="width:${4000 / mtu}%"></i><i style="width:${result.srh * 100 / mtu}%"></i><i style="width:${inner * 100 / mtu}%"></i></div>
                    <div class="legend"><span>IPv6 40 B</span><span>SRH ${result.srh} B</span><span>IPv4 ${inner} B</span></div>
                    <small>${t('内側の上限', 'Maximum inner size')} <b>${result.limit} B</b></small>
                </div>`;
            };
            show(row('H.Encaps', full) + row('H.Encaps.Red', red) +
                note(t(`Red で <b>${full.bytes - red.bytes} B</b> 節約できます。`, `Reduced mode saves <b>${full.bytes - red.bytes} B</b>. `) +
                (count === 1 ? t('SID が 1 個なので SRH 全体を省略します。', 'A single SID needs no SRH.') :
                    t('先頭の SID を外側の IPv6 宛先だけに書きます。', 'The first SID appears only in the outer IPv6 destination.'))));
        };
    }

    function usid(form, show) {
        form.innerHTML = `<fieldset><legend>${t('uN を処理する中継点の数', 'Number of uN waypoints')}</legend>
            ${radios('hops', ['1', '2', '3'])}</fieldset>
            <div class="steps">${button('step', t('前の状態', 'Previous'), -1)}
            <b></b>${button('step', t('uN を実行', 'Apply uN'), 1)}</div>`;
        let step = 0;
        form.addEventListener('reset', () => { step = 0; });
        form.addEventListener('input', () => { step = 0; });
        form.addEventListener('click', e => {
            if (!e.target.dataset.step) return;
            step += Number(e.target.dataset.step);
            render();
        });
        function render() {
            const hops = Number(form.elements.hops.value) + 1;
            const {address, words, terminal} = models.container(hops, step);
            form.querySelector('[data-step="-1"]').disabled = !step;
            form.querySelector('[data-step="1"]').disabled = terminal;
            form.querySelector('.steps b').textContent = `${step} / ${hops}`;
            const slots = words.map((word, i) => {
                const type = i < 2 ? 'block' : i === 2 || (terminal && i === 3) ? 'active' : word === '0000' ? 'empty' : 'later';
                return `<span class="${type}">${word}</span>`;
            }).join('');
            const match = terminal ? address + '/128' : `fd00:aaaa:${words[2]}::/48`;
            show(`<div class="words">${slots}</div>
                <div class="legend"><span>Block</span><span>${t('処理対象', 'Active')}</span><span>${t('後続', 'Remaining')}</span></div>` +
                metrics([[t('IPv6 宛先', 'IPv6 destination'), address.replaceAll(':', ':<wbr>')], [t('一致した SID', 'Matching SID'), match]]) +
                note(terminal ? t('出口の <b>End.DT4</b> が /128 で一致します。ここで IPv4 パケットを取り出して VRF の経路表を引きます。',
                    '<b>End.DT4</b> matches the /128 at egress. It extracts IPv4 and consults the VRF.') :
                    t(`<b>uN</b> が ${words[2]} を消費すると、次は ${words[3]} がブロックの直後に来ます。`,
                        `<b>uN</b> consumes ${words[2]}. The next word after the block will be ${words[3]}.`)));
        }
        return render;
    }

    function gtp(form, show) {
        const presets = ['0x00000001', '0x12345678', '0xdeadbeef'];
        const hexByte = b => '0x' + b.toString(16).padStart(2, '0');
        form.innerHTML = `
            <fieldset><legend>${t('モード', 'Mode')}</legend>
                ${radios('mode', ['H.M.GTP4.D (IPv4)', 'H.M.GTP6.D (IPv6)'])}</fieldset>
            <div class="controls">
                <label>${t('IPv4 宛先（gNB / UPF）', 'IPv4 destination (gNB / UPF)')}
                    <input type="text" name="ip" inputmode="decimal" maxlength="15" value="192.0.2.10" spellcheck="false">
                </label>
                <label>TEID (hex)
                    <input type="text" name="teid" maxlength="10" value="0x12345678" spellcheck="false">
                </label>
            </div>
            <div class="presets">${presets.map(val => button('teid', val, val)).join('')}</div>
            <div class="controls">
                ${field('qfi', 'QFI (0-63)', 9, 0, 63)}
                ${field('offset', 'args_offset (0-12)', 6, 0, 12)}
            </div>
            ${check('rqi', t('RQI ビットを有効にする', 'Set RQI bit'))}`;
        const v = form.elements;
        function render() {
            const mode = v.mode.value === '1' ? 'gtp6' : 'gtp4';
            v.ip.disabled = mode === 'gtp6';
            const rawTeid = v.teid.value.trim();
            const teidOk = /^(?:0[xX])?[0-9a-fA-F]{1,8}$/.test(rawTeid);
            const teid = teidOk ? parseInt(rawTeid.replace(/^0[xX]/, ''), 16) : NaN;
            v.teid.setAttribute('aria-invalid', String(!teidOk));
            const numsOk = v.qfi.validity.valid && v.offset.validity.valid;
            if (!teidOk || !numsOk) {
                v.ip.setAttribute('aria-invalid', 'false');
                return show(error(t(
                    'TEID は 32 ビット 16 進数、QFI は 0～63、args_offset は 0～12 の整数で指定してください。',
                    'Enter a 32-bit hex TEID, integer QFI 0-63, and integer args_offset 0-12.',
                )));
            }
            const res = models.gtpArgs(mode, v.ip.value.trim(), teid, +v.qfi.value, v.rqi.checked, +v.offset.value);
            v.ip.setAttribute('aria-invalid', String(mode === 'gtp4' && !res));
            if (!res) {
                return show(error(t(
                    '有効な IPv4 アドレスを入力してください。',
                    'Enter a valid IPv4 address.',
                )));
            }
            if (res.dropped) {
                const behavior = mode === 'gtp4' ? 'H.M.GTP4.D' : 'H.M.GTP6.D';
                return show(
                    metrics([
                        [t('結果', 'Result'), 'GTP_DROP'],
                        [t('引数長', 'Args length'), `${res.argsLen} B`],
                        [t('最大 args_offset', 'Max args_offset'), `${res.maxOffset}`],
                    ]) +
                    note(t(
                        `<b>GTP_DROP</b>（<code>STATS_GTP_DROP</code>）。${behavior} の引数は ${res.argsLen} バイトあるため、<code>args_offset=${res.offset}</code> では 16 バイトの SID に収まりません（上限 ${res.maxOffset}）。`,
                        `<b>GTP_DROP</b> (<code>STATS_GTP_DROP</code>). ${behavior} writes ${res.argsLen} bytes, so <code>args_offset=${res.offset}</code> exceeds the 16-byte SID (maximum ${res.maxOffset}).`,
                    ))
                );
            }
            const slots = res.words.map((word, i) => `<span class="${res.wordKinds[i]}">${word}</span>`).join('');
            const pscHex = hexByte(res.pscByte);
            const mobHex = hexByte(res.mobByte);
            const gtpuLabel = res.gtpuBytes === 16 ? '16 B (PSC)' : '8 B (no PSC)';
            const end = res.offset + res.argsLen - 1;
            const qfiMsg = res.gtpuBytes === 16 ?
                t(
                    `byte ${res.offset}～${end} に ${res.argsLen} バイトの引数を書き込みます。3GPP PSC は下位 6 ビットに QFI を置きますが（${pscHex}）、RFC 9433 の Args.Mob.Session は上位 6 ビットへ左シフトします（${mobHex}）。`,
                    `Writes ${res.argsLen} argument bytes at bytes ${res.offset}-${end}. The 3GPP PSC puts QFI in the low 6 bits (${pscHex}), whereas RFC 9433 Args.Mob.Session shifts QFI into the high 6 bits (${mobHex}).`,
                ) :
                t(
                    `byte ${res.offset}～${end} に ${res.argsLen} バイトの引数を書き込みます。QFI=0 かつ RQI=0 のため、出口は拡張ヘッダーを省いた 8 バイトの GTP-U ヘッダーを生成します。`,
                    `Writes ${res.argsLen} argument bytes at bytes ${res.offset}-${end}. With QFI=0 and RQI=0, egress emits the minimal 8-byte GTP-U header without a PDU Session Container.`,
                );
            const overlapMsg = res.offset < 6 ?
                t(' args_offset が 6 未満のため、/48 locator の一部を上書きしています。',
                    ' Because args_offset is below 6, the arguments overwrite part of the /48 locator.') : '';
            show(`<div class="words">${slots}</div>
                <div class="legend"><span>${t('Locator / Func', 'Locator / Func')}</span><span>Args.Mob.Session</span><span>${t('ゼロ', 'Zero')}</span></div>` +
                metrics([
                    [t('生成される SRv6 SID', 'Resulting SRv6 SID'), res.sid.replaceAll(':', ':<wbr>')],
                    ['PSC (3GPP) → Args (RFC 9433)', `${pscHex} → ${mobHex}`],
                    [t('下り GTP-U ヘッダー', 'Downlink GTP-U header'), gtpuLabel],
                ]) +
                note(qfiMsg + overlapMsg));
        }
        form.addEventListener('click', e => {
            if (!e.target.dataset.teid) return;
            v.teid.value = e.target.dataset.teid;
            render();
        });
        return render;
    }

    function pipeline(nodes) {
        return '<div class="pipeline">' + nodes.map(([label, value, state]) =>
            `<div class="${state}"><small>${label}</small><b>${value}</b></div>`).join('') + '</div>';
    }

    function counter(form, show) {
        const titles = [
            t('ELF を検査', 'Validate the ELF'), t('slot に登録', 'Register the program'),
            t('SID を設定', 'Point the SID at slot 32'), t('最初の送信', 'Send the first batch'),
            t('同じ slot で差し替え', 'Replace in place'), t('もう一度送信', 'Send another batch'),
            t('経路を戻し SID を削除', 'Restore the route and delete the SID'), t('登録を解除', 'Unregister'),
        ];
        const commands = ['plugin validate', 'plugin register', 'sid create', 'ping -6',
            'plugin register', 'ping -6', 'sid delete', 'plugin unregister'];
        let stage = 0;
        form.innerHTML = `
            <div class="controls">
                <fieldset><legend>aux · increment</legend>${radios('increment', ['0', '1', '10'], 2)}</fieldset>
                <fieldset><legend>${t('1 回に送る個数', 'Requests per batch')}</legend>${radios('count', ['1', '3', '5'], 1)}</fieldset>
            </div>
            <div class="steps">
                ${button('move', t('前へ', 'Back'), -1)}
                <b></b>${button('move', t('次へ', 'Next'), 1)}
            </div>
            <div class="phase-track" aria-hidden="true">${titles.map(() => '<span></span>').join('')}</div>`;
        const [back, next] = form.querySelectorAll('[data-move]');
        function render() {
            const count = [1, 3, 5][form.elements.count.value];
            const increment = [0, 1, 10][form.elements.increment.value];
            const {registered, bound, replacement, delta, packets, total} = models.counter(stage, increment, count);
            const programs = replacement ? 'capped.o' : 'plugin.o';
            const label = `${stage + 1}/8 · ${titles[stage]}`;
            form.querySelector('.steps b').textContent = label;
            form.querySelectorAll('.phase-track span').forEach((bar, i) => bar.classList.toggle('reached', i <= stage));
            back.disabled = stage === 0;
            next.disabled = stage === titles.length - 1;
            const messages = [
                t('検査は手元で完了します。まだ daemon の状態は変わりません。', 'This local check leaves the daemon unchanged.'),
                t('slot 32 にプログラムが入りました。次に、この slot を呼ぶ SID を作ります。', 'Slot 32 now holds the program. Next, create a SID to invoke it.'),
                t(`action 32 がこの SID を slot 32 に結びます。設定値は ${increment}、実際の加算量は ${delta} です。`, `Action 32 links this SID to slot 32. The configured increment is ${increment} and each call adds ${delta}.`),
                t(`${count} 個を処理し、固有の map に ${count} × ${delta} = ${total} を記録します。End が宛先を次の SID に進めます。`, `The private map records ${count} × ${delta} = ${total}. End advances to the next SID.`),
                t('SID と slot の統計は残ります。新しいプログラムの固有の map は 0 から始まり、加算量の上限は 4 です。', 'The SID and slot stats stay in place. The new private map starts at zero. Each call adds at most 4.'),
                t(`slot は累計 ${packets} 個。今の map にあるのは今回の ${count} × ${delta} = ${total} だけです。`, `The slot has seen ${packets} packets overall. The new map contains only ${count} × ${delta} = ${total}.`),
                t('入口の経路を元に戻し、この SID を削除します。プログラムの登録はまだ残っています。', 'Revert the ingress route and remove the SID. The program is still registered.'),
                t('slot が空になり、次回起動時の登録記録も消えます。解除は plugin list で確かめます。', 'The slot is empty and the saved registration is gone. Verify with plugin list.'),
            ];
            const passage = stage === 3 || stage === 5;
            const location = passage ? 'host1 → router3' : stage === 0 ? 'CLI' : 'router2';
            show(`<div class="phase-caption"><b>${commands[stage]}</b><span>${location}</span></div>` +
                pipeline([
                    ['fc00:2::32/128', bound ? 'action 32' : t('未設定', 'Absent'), bound ? 'on' : ''],
                    ['slot 32', registered ? programs : t('空き', 'Empty'), registered ? 'on' : ''],
                    [t('組み込み', 'Built-in'), 'End', passage ? 'on' : ''],
                ]) + metrics([[t('slot の累計', 'Slot packets'), packets], [t('1 個の加算量', 'Step per packet'), bound ? delta : '—'],
                    [t('固有の map', 'Private map'), total ?? '—']]) + note(messages[stage]));
        }
        for (const item of [back, next]) {
            item.onclick = () => {
                stage += Number(item.dataset.move);
                render();
                if (item.disabled) (stage ? back : next).focus();
            };
        }
        form.addEventListener('reset', () => { stage = 0; });
        return render;
    }

    function observer(form, show) {
        const stages = [
            t('登録前', 'Not registered'), t('登録後', 'Registered'),
            t('差し替え後', 'Replaced'), t('解除後', 'Unregistered'),
        ];
        const findings = [
            t('東京のルーターは、組み込みの EVPN 処理で大阪の端末の MAC アドレスを転送表に登録します。',
                'Tokyo’s built-in EVPN handler installs the Osaka host’s MAC address in the forwarding database.'),
            t('登録すると、vinberod が受信済みの経路を plugin に渡します。大阪からの次の広告を待たずに記録できます。',
                'On registration, vinberod replays the route to the plugin. It can log the MAC without waiting for another advertisement.'),
            t('同じ名前で登録し直すと、新しい Go のコードが同じ経路を受け取り、メッセージの先頭に lab-v2 を付けます。',
                'Registering under the same name gives the new Go code the same route. It adds lab-v2 to the message.'),
            t('解除すると、この plugin からの出力は止まります。記録済みのログと転送表のエントリは残ります。',
                'The plugin stops logging. Earlier messages and the forwarding entry remain.'),
        ];
        form.innerHTML = `<fieldset aria-label="${t('東京の WASM plugin', 'WASM plugin in Tokyo')}">
            ${radios('stage', stages, 1)}</fieldset>`;
        const mac = '<strong>aa:bb:cc:00:00:20</strong>';
        return () => {
            const stage = Number(form.elements.stage.value);
            const prefix = stage === 2 ? '<mark>lab-v2</mark> ' : '';
            const log = stage === 1 || stage === 2 ?
                `<code>${prefix}BGP family=25/70 peer=2001:db8:ff::2 …<br>withdraw=false nlri=…<wbr>[mac:${mac}] …</code>` :
                t('新しい出力なし', 'No new output');
            show(`<div class="observer-output">
                <div><b>${t('東京の転送表（FDB）', 'Tokyo’s forwarding table (FDB)')}</b><code>${mac}</code></div>
                <div><b>${t('plugin の新しいログ（抜粋）', 'New plugin log (excerpt)')}</b>${log}</div>
            </div>` + note(findings[stage]));
        };
    }

    function policy(form, show) {
        form.innerHTML = `<fieldset><legend>PE2 · allowed_underlay_prefix</legend>
            ${radios('prefix', models.prefixes)}</fieldset>
            ${check('reply', t('host2 から host1 への復路がある', 'A return route from host2 to host1 exists'), true)}`;
        const hex = byte => byte.toString(16).padStart(2, '0');
        return () => {
            const {aux, allowed, reply} = models.sourcePolicy(+form.elements.prefix.value, form.elements.reply.checked);
            const rows = [0, 8, 16, 24].map(offset => {
                const bytes = Array.from(aux.slice(offset, offset + 8), hex).join(' ');
                return `<span><b>${offset.toString().padStart(2, '0')}</b>${bytes}</span>`;
            });
            const explanation = !allowed ?
                t('外側の送信元 fd00:100:: は許可範囲の外です。拒否カウンタが 1 増え、End.DT4 には進みません。', 'The outer source fd00:100:: is outside the allowed prefix. The reject counter rises by one and processing stops before End.DT4.') :
                !reply ? t('要求は host2 に届きます。許可カウンタは 1 増えますが、応答が host1 に戻りません。', 'The request reaches host2. The allow counter rises by one but the reply cannot reach host1.') :
                t('許可カウンタが 1 増えます。End.DT4 が IPv4 パケットを取り出し、vrf-cust で転送します。応答も届きます。', 'The allow counter rises by one. End.DT4 decapsulates IPv4 and forwards in vrf-cust. The reply reaches host1.');
            show(pipeline([
                [t('経路広告', 'BGP route'), '10.2.0.0/24', 'on'],
                ['XDP', allowed ? 'allow +1' : 'reject +1', allowed ? 'on' : 'off'],
                [t('応答', 'Echo reply'), reply ? t('受信', 'Received') : t('なし', 'None'), reply ? 'on' : 'off'],
            ]) + note(explanation) + `<div class="aux-bytes">
                <div><b>aux · 32 bytes</b><small>${t('先頭からの位置は 10 進数、値は 16 進数です。', 'Offsets in decimal, bytes in hex.')}</small>
                <small>${t('許可範囲', 'Masked prefix')}<br><strong>${aux[8] === 64 ? 'fd00:100::/64' : models.prefixes[form.elements.prefix.value]}</strong></small></div>
                <code>${rows.join('')}</code></div>`);
        };
    }

    function status(form, show) {
        const cases = [
            t('通常', 'Normal'), t('経路再生', 'Replay'), t('入力欠落', 'Lost input'),
            t('撤去待ち', 'Cleanup'), t('停止', 'Stopped'), t('復元失敗', 'Restore failure'),
        ];
        const hints = {
            running: t('経路が反映されたかは、対象の転送表や受信側でも確認します。', 'Check the forwarding table or receiving peer to confirm that the route took effect.'),
            replaying: t('入力用の経路を再生しています。少し待ち、input_ready が true になるか確認します。', 'The host is replaying routes. Check again to see whether input_ready becomes true.'),
            'input-incomplete': t('input_fault に原因が出ます。再生が完了したら、同じ障害が繰り返されていないか確かめます。', 'Read input_fault. After the next replay, check whether the fault recurs.'),
            'cleanup-pending': t('以前の出力の撤去が残っています。デーモンのログを読み、cleanup_pending が解消するか確かめます。', 'Some outputs still need removal. Check the daemon log and watch for cleanup_pending to clear.'),
            stopped: t('登録名は残ります。新しいイベントの配送は止まっています。再起動の回数とデーモンのログを確認します。', 'The name remains registered. Event delivery has stopped. Check the restart count and the daemon log.'),
            unrestored: t('登録の復元に失敗しました。保存した登録を残したまま、reason とデーモンのログを確認します。', 'The registration failed to restore. Keep the stored registration while checking reason and the daemon log.'),
        };
        const sample = i => {
            const name = 'edge-demo';
            if (i === 5) return {plugins: [], unrestored: [{name, reason: 'module version mismatch'}]};
            const p = {name, dead: i === 4, cleanup_pending: i === 3, input_ready: i === 0,
                input_fault: i === 2 || i === 3 ? 'input: max_paths exceeded' : ''};
            if (i !== 4) p.input = {version: 1};
            return {plugins: [p], unrestored: []};
        };
        form.innerHTML = `
            <fieldset><legend>${t('入力', 'Source')}</legend>
                ${radios('source', [t('6 つの例で試す', 'Try six examples'), t('JSON を貼り付ける', 'Paste JSON')])}</fieldset>
            <fieldset data-samples><legend>${t('状態', 'Scenario')}</legend>${radios('scenario', cases, 4)}</fieldset>
            <label hidden>vinbero --json plugin cplane stats
                <textarea rows="5" spellcheck="false" autocomplete="off" autocapitalize="off" translate="no"></textarea>
                <small>${t('このページ内で処理します。リセットで入力を消せます。', 'Processed in this page. Reset clears your input.')}</small>
            </label>
            <label hidden>${t('確認する plugin', 'Inspect plugin')}<select></select></label>`;
        const input = form.querySelector('textarea');
        const select = form.querySelector('select');
        const result = form.nextElementSibling;
        function display({plugin: p, state}, example) {
            const failed = state === 'unrestored';
            const facts = failed ? {reason: p.reason} : {
                dead: p.dead, cleanup_pending: p.cleanup_pending, input_fault: p.input_fault,
                input: p.input ? t('あり', 'present') : t('なし', 'absent'), input_ready: p.input_ready,
            };
            const absent = t('名前なし', 'Name absent');
            const heading = failed ? 'stats · unrestored' : 'stats · STATE';
            const value = failed ? t('復元失敗', 'Restore failed') : state;
            const title = example ? 'list · NAME' : 'stats · name';
            show(`<div class="status-readout">
                    <div><small>${title}</small><strong></strong></div>
                    <div data-state="${state}"><small>${heading}</small><strong>${value}</strong></div>
                </div><dl class="status-facts"></dl>` + note(hints[state]));
            // Names, faults and reasons can come from pasted JSON. Keep them as plain text.
            result.querySelector('strong').textContent = example && failed ? absent : p.name;
            const factsNode = result.querySelector('dl');
            for (const [label, value] of Object.entries(facts)) {
                const pair = document.createElement('div');
                const key = document.createElement('dt');
                const val = document.createElement('dd');
                key.textContent = label;
                val.textContent = value === '' ? '""' : String(value);
                pair.append(key, val);
                factsNode.append(pair);
            }
        }
        let rows = [];
        return event => {
            if (event?.target === select) return display(rows[+select.value], false);
            const example = form.elements.source.value === '0';
            form.querySelector('[data-samples]').hidden = !example;
            input.parentElement.hidden = example;
            select.parentElement.hidden = true;
            select.replaceChildren();
            rows = [];
            if (example) return display(models.pluginRows(sample(+form.elements.scenario.value))[0], true);
            if (!input.value.trim()) return show(note(t('コマンドの出力をそのまま貼り付けてください。', 'Paste the full command output.')));
            if (input.value.length > 500000) return show(error(t('出力が大きいため、--name で 1 件に絞ってください。', 'Output too large. Use --name to select one plugin.')));
            let snapshot;
            try { snapshot = JSON.parse(input.value); } catch { /* handled below */ }
            rows = models.pluginRows(snapshot);
            if (!rows) return show(error(t('stats の JSON を読み取れません。表が出た場合は CLI の版を確認してください。', 'Expected stats JSON. If you got a table, check your CLI version.')));
            if (!rows.length) return show(note(t('登録と復元失敗は、ともに 0 件です。', 'No registrations or restore failures.')));
            if (rows.length > 1) {
                rows.forEach(({plugin, state}, i) => select.add(new Option(plugin.name + ' · ' + state, i)));
                select.parentElement.hidden = false;
            }
            display(rows[0], false);
        };
    }

    const init = {status, vrf, mac, ecmp, mtu, usid, gtp, counter, observer, policy};
    for (const lab of document.querySelectorAll('[data-lab]')) {
        const kind = lab.dataset.lab;
        if (!Object.hasOwn(init, kind)) continue;
        const title = kind === 'status' ? t('制御プレーンの状態', 'Control-plane plugin status') :
            kind === 'observer' ? t('ログの変化を試す（模擬表示）', 'Route log simulation') :
            kind === 'counter' || kind === 'policy' ? t('プラグインの動作例', 'Plugin simulation') :
            t('転送シミュレーション', 'Browser simulation');
        lab.innerHTML = `<div class="lab-bar"><b>${title}</b>
            <button type="button">${t('リセット', 'Reset')}</button></div>
            <form autocomplete="off"></form><div class="lab-result" aria-live="polite" aria-atomic="true"></div>`;
        const form = lab.querySelector('form');
        const result = lab.querySelector('.lab-result');
        const render = init[kind](form, html => { result.innerHTML = html; });
        lab.querySelector('.lab-bar button').onclick = () => { form.reset(); render(); };
        form.addEventListener('submit', e => e.preventDefault());
        form.addEventListener('input', render);
        form.addEventListener('keydown', e => e.stopPropagation());
        render();
    }

    const catalog = document.querySelector('.plugin-catalog');
    if (catalog) {
        const recipes = [...catalog.querySelectorAll('details.recipe')];
        const groups = [...catalog.querySelectorAll('h2')].map(heading => {
            const elements = [heading];
            let el = heading.nextElementSibling;
            while (el && !el.matches('details.recipe, h2')) {
                elements.push(el);
                el = el.nextElementSibling;
            }
            return {elements, kind: el?.dataset.kind};
        });
        const form = document.createElement('form');
        form.className = 'term-filter recipe-filter';
        form.innerHTML = `<div class="controls">
            <label>${t('目的またはサンプル名', 'Task or example name')}
            <input type="search" placeholder="XDP SID" autocomplete="off"></label>
            <fieldset><legend>${t('種類', 'Type')}</legend>
                ${radios('type', [t('すべて', 'All'), 'XDP', 'WASM'])}
            </fieldset>
            </div><b role="status"></b>
            <button type="reset">${t('絞り込みを解除', 'Clear filters')}</button>`;
        catalog.prepend(form);
        function filterRecipes() {
            const query = form.querySelector('input[type=search]').value.trim().toLowerCase();
            const words = query.split(/[\s、,]+/);
            const kind = ['', 'xdp', 'wasm'][form.elements.type.value];
            const visible = new Set();
            let count = 0;
            for (const card of recipes) {
                const title = card.querySelector('summary').textContent.toLowerCase();
                const key = card.dataset.kind;
                card.hidden = !!(kind && kind !== key) || !words.every(w => (key + ' ' + title).includes(w));
                if (card.hidden) continue;
                visible.add(key);
                count++;
            }
            for (const group of groups) {
                for (const el of group.elements) el.hidden = !visible.has(group.kind);
            }
            form.querySelector('[role=status]').textContent = t(`${recipes.length} 件中 ${count} 件`, `${count} of ${recipes.length} results`);
        }
        form.addEventListener('input', filterRecipes);
        form.addEventListener('keydown', e => e.stopPropagation());
        form.addEventListener('submit', e => e.preventDefault());
        form.addEventListener('reset', () => requestAnimationFrame(filterRecipes));
        filterRecipes();
    }

    const glossary = document.querySelector('.glossary');
    if (glossary) {
        const groups = [...glossary.querySelectorAll('h2')].map(heading => ({
            heading, rows: [...heading.nextElementSibling.querySelectorAll('li')],
        }));
        glossary.insertAdjacentHTML('afterbegin', `<div class="term-filter">
            <label>${t('用語を検索', 'Filter terms')}<input type="search" placeholder="${t('例　経路 または VRF', 'Try SID or VRF')}"></label>
            <b role="status"></b></div>`);
        const input = glossary.querySelector('input');
        input.addEventListener('keydown', e => e.stopPropagation());
        function filter() {
            let count = 0;
            const terms = input.value.trim().toLowerCase().split(/[\s、,]+/);
            for (const {heading, rows} of groups) {
                for (const row of rows) {
                    const text = row.textContent.toLowerCase();
                    row.hidden = !terms.every(term => text.includes(term));
                    if (!row.hidden) count++;
                }
                heading.hidden = heading.nextElementSibling.hidden = rows.every(row => row.hidden);
            }
            glossary.querySelector('[role=status]').textContent = t(`${count} 件`, `${count} matches`);
        }
        input.addEventListener('input', filter);
        filter();
    }
})();
