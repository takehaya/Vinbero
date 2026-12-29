# 転送の理解度チェック

<nav class="lab-nav" aria-label="転送実験">

[VRF](lab_vrf.md) [MAC 学習](lab_mac.md) [ECMP](lab_ecmp.md) [MTU](lab_mtu.md) [uSID](lab_usid.md) **確認問題**

</nav>

選択肢を押すと、判定と理由が表示されます。条件を変えて試したい場合は、各問の解説から実験に戻れます。

<div class="scoreboard" hidden></div>

## VRF

<fieldset class="question">
<legend>green に登録された 10.2.0.0/16 と blue の 10.2.0.0/24 があります。green に入った 10.2.0.10 宛てのパケットにはどちらが一致しますか。</legend>
<label><input type="radio" name="case0"><span>blue の /24</span></label>
<label><input type="radio" name="case0" data-correct><span>green の /16</span></label>
<label><input type="radio" name="case0"><span>どちらも不一致</span></label>
<div class="reason" aria-live="polite">
<b>正解は「green の /16」です。</b>
<p>まず入口の VRF で経路を絞ります。blue の /24 は比較対象に入りません。</p>
</div>
</fieldset>

[VRF の解説に戻る](lab_vrf.md)

## MAC 学習

<fieldset class="question">
<legend>FDB が空の状態で東京の A が大阪の B に 1 フレーム送りました。大阪の PE がそのフレームから学ぶのはどの情報ですか。</legend>
<label><input type="radio" name="case1" data-correct><span>A は東京にいる</span></label>
<label><input type="radio" name="case1"><span>B は大阪にいる</span></label>
<label><input type="radio" name="case1"><span>A と B の両方の場所</span></label>
<div class="reason" aria-live="polite">
<b>正解は「A は東京にいる」です。</b>
<p>大阪が学ぶのは内側の送信元 MAC と、外側の送信元から特定した対向 PE の組です。B の場所を東京が学ぶには、B が送ったフレームを東京が受信する必要があります。</p>
</div>
</fieldset>

[MAC 学習の解説に戻る](lab_mac.md)

## ECMP

<fieldset class="question">
<legend>経路 A、B、C の重みは順に 2、1、1 です。すべて同順位で稼働し、ハッシュ値を 4 で割った余りは 2 です。選ばれる経路はどれですか。</legend>
<label><input type="radio" name="case2"><span>経路 A</span></label>
<label><input type="radio" name="case2"><span>経路 C</span></label>
<label><input type="radio" name="case2" data-correct><span>経路 B</span></label>
<div class="reason" aria-live="polite">
<b>正解は「経路 B」です。</b>
<p>余りは 0 から数えます。0 と 1 が A、2 が B、3 が C に割り当たります。</p>
</div>
</fieldset>

[ECMP の解説に戻る](lab_ecmp.md)

## 経路 MTU

<fieldset class="question">
<legend>経路 MTU が 1500 バイトで SID は 1 個です。H.Encaps.Red で運べる内側の IP パケットの上限は何バイトですか。</legend>
<label><input type="radio" name="case3"><span>1436 B</span></label>
<label><input type="radio" name="case3" data-correct><span>1460 B</span></label>
<label><input type="radio" name="case3"><span>1452 B</span></label>
<div class="reason" aria-live="polite">
<b>正解は「1460 B」です。</b>
<p>先頭の SID だけなら SRH は付きません。外側の IPv6 ヘッダー 40 バイトだけを差し引きます。</p>
</div>
</fieldset>

[経路 MTU の解説に戻る](lab_mtu.md)

## uSID

<fieldset class="question">
<legend>F3216 の uN で fd00:aaaa:b002:b003:d004:: を 1 回処理した後の宛先はどれですか。</legend>
<label><input type="radio" name="case4" data-correct><span>fd00:aaaa:b003:d004::</span></label>
<label><input type="radio" name="case4"><span>fd00:aaaa:d004::</span></label>
<label><input type="radio" name="case4"><span>aaaa:b002:b003:d004::</span></label>
<div class="reason" aria-live="polite">
<b>正解は「fd00:aaaa:b003:d004::」です。</b>
<p>共通の fd00:aaaa を残し、b002 を 1 個消費します。b003 と d004 が左に詰まります。</p>
</div>
</fieldset>

[uSID の解説に戻る](lab_usid.md)

## BGP と復路

<fieldset class="question">
<legend>東京から大阪に送った ping は大阪の端末に届き、応答は大阪側のルーターまで来ています。次にそのルーターで調べる経路はどれですか。</legend>
<label><input type="radio" name="case5"><span>東京のルーターにある大阪宛ての経路</span></label>
<label><input type="radio" name="case5"><span>大阪の端末に直結する経路</span></label>
<label><input type="radio" name="case5" data-correct><span>大阪側の顧客 VRF にある東京宛ての経路</span></label>
<div class="reason" aria-live="polite">
<b>正解は「大阪側の顧客 VRF にある東京宛ての経路」です。</b>
<p>返事の宛先は東京の端末です。大阪の顧客 VRF に東京宛ての経路が入っているか、東京の SID が付いているかを確認します。</p>
</div>
</fieldset>

[BGP と復路の解説に戻る](route_walk.md)
