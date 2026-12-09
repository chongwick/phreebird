<?php
// Test: does freeing a 256-byte string and spraying 256-byte strings reuse the slot?
error_reporting(0);

// Allocate and free a 256-byte string
$victim = str_repeat("V", 231);  // 24+231+1 = 256 → bin 15
$victim_id = spl_object_id((object)['x' => &$victim]);  // just for reference
unset($victim);

// Spray
$spray = [];
$base = str_repeat("\xCC", 231);
for ($i = 0; $i < 100; $i++) {
    $s = $base;
    $s[0] = chr($i);
    $spray[] = $s;
}

echo "sprayed " . count($spray) . "\n";
echo "done\n";
