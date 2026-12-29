# Check your understanding

<nav class="lab-nav" aria-label="Forwarding labs">

[VRF](lab_vrf.md) [MAC](lab_mac.md) [ECMP](lab_ecmp.md) [MTU](lab_mtu.md) [uSID](lab_usid.md) **Quiz**

</nav>

Choose an answer to see the result and reasoning. Each explanation links back to the example.

<div class="scoreboard" hidden></div>

## VRF

<fieldset class="question">
<legend>Green has 10.2.0.0/16 and blue has 10.2.0.0/24. Which route matches a packet for 10.2.0.10 arriving in green?</legend>
<label><input type="radio" name="case0"><span>The blue /24</span></label>
<label><input type="radio" name="case0" data-correct><span>The green /16</span></label>
<label><input type="radio" name="case0"><span>Neither route</span></label>
<div class="reason" aria-live="polite">
<b>Correct answer · The green /16</b>
<p>The ingress VRF narrows the search first. The blue /24 never enters the comparison.</p>
</div>
</fieldset>

[VRF example](lab_vrf.md)

## MAC learning

<fieldset class="question">
<legend>The FDBs start empty. A in Tokyo sends one frame to B in Osaka. What does the Osaka PE learn from that frame?</legend>
<label><input type="radio" name="case1" data-correct><span>A is in Tokyo</span></label>
<label><input type="radio" name="case1"><span>B is in Osaka</span></label>
<label><input type="radio" name="case1"><span>The locations of both A and B</span></label>
<div class="reason" aria-live="polite">
<b>Correct answer · A is in Tokyo</b>
<p>Osaka associates the inner source MAC with the peer identified by the outer source. Tokyo learns the location of B when it receives a frame from B.</p>
</div>
</fieldset>

[MAC learning example](lab_mac.md)

## ECMP

<fieldset class="question">
<legend>Paths A, B and C have weights 2, 1 and 1, respectively. All are up at equal priority. The hash modulo 4 is 2. Which path wins?</legend>
<label><input type="radio" name="case2"><span>Path A</span></label>
<label><input type="radio" name="case2"><span>Path C</span></label>
<label><input type="radio" name="case2" data-correct><span>Path B</span></label>
<div class="reason" aria-live="polite">
<b>Correct answer · Path B</b>
<p>Remainders start at zero. A owns 0 and 1, B owns 2 and C owns 3.</p>
</div>
</fieldset>

[ECMP example](lab_ecmp.md)

## Path MTU

<fieldset class="question">
<legend>The path MTU is 1500 bytes. With one SID and H.Encaps.Red, what is the largest inner IP packet that fits?</legend>
<label><input type="radio" name="case3"><span>1436 B</span></label>
<label><input type="radio" name="case3" data-correct><span>1460 B</span></label>
<label><input type="radio" name="case3"><span>1452 B</span></label>
<div class="reason" aria-live="polite">
<b>Correct answer · 1460 B</b>
<p>A single SID needs no SRH. Subtract only the 40-byte outer IPv6 header.</p>
</div>
</fieldset>

[Path MTU example](lab_mtu.md)

## uSID

<fieldset class="question">
<legend>What is the destination after one F3216 uN operation on fd00:aaaa:b002:b003:d004::?</legend>
<label><input type="radio" name="case4" data-correct><span>fd00:aaaa:b003:d004::</span></label>
<label><input type="radio" name="case4"><span>fd00:aaaa:d004::</span></label>
<label><input type="radio" name="case4"><span>aaaa:b002:b003:d004::</span></label>
<div class="reason" aria-live="polite">
<b>Correct answer · fd00:aaaa:b003:d004::</b>
<p>Keep the fd00:aaaa block and consume b002. The words b003 and d004 shift left.</p>
</div>
</fieldset>

[uSID example](lab_usid.md)

## BGP and return traffic

<fieldset class="question">
<legend>A ping from Tokyo reaches the Osaka host. Its reply reaches the Osaka router. Which route on that router should you check next?</legend>
<label><input type="radio" name="case5"><span>The Osaka route on the Tokyo router</span></label>
<label><input type="radio" name="case5"><span>The directly connected Osaka subnet</span></label>
<label><input type="radio" name="case5" data-correct><span>The Tokyo route in the Osaka customer VRF</span></label>
<div class="reason" aria-live="polite">
<b>Correct answer · The Tokyo route in the Osaka customer VRF</b>
<p>The reply is destined for the Tokyo host. Check the Osaka customer VRF for the Tokyo route and the Tokyo SID.</p>
</div>
</fieldset>

[BGP and return traffic example](route_walk.md)
