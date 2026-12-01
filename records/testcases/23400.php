// source: corpus/issues/23400.md (2 blocks)

// --- block 0: block_0.php ---
<?php
// preload.php, loaded via opcache.preload so target_fn() is ZEND_ACC_IMMUTABLE
function target_fn() { repro_probe(); }

// --- block 1: block_1.php ---
<?php
// main.php
target_fn();                 // populates the cache slot
repro_destroy_generation();  // zend_arena_destroy(my_arena); my_arena = NULL;
target_fn();                 // same thread, same op_array, no recompile in between
