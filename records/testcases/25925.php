// source: corpus/issues/25925.md (2 blocks)

// --- block 0: req1.php ---
<?php
/* Cluster 85 (request 1 of 2): a user stream filter's onClose() runs when the
 * stream resource is destroyed in zend_shutdown_executor_values(), i.e. after
 * ext/standard RSHUTDOWN already destroyed / NULLed BG(user_tick_functions) and
 * after php_deactivate_ticks().  onClose() calls register_tick_function(),
 * which allocates a brand-new request-heap zend_llist and stores it in the
 * persistent BG slot.  The stream is kept alive through $GLOBALS so the close
 * is deferred to executor-value shutdown (verified with the header-callback
 * marker: close happens after php_output_deactivate). */
file_put_contents(__DIR__ . "/trace.log", "req1-pid " . getmypid() . " " . microtime(true) . "\n", FILE_APPEND);

class TickFilter extends php_user_filter {
    public function filter($in, $out, &$consumed, $closing): int {
        while ($bucket = stream_bucket_make_writeable($in)) {
            $consumed += $bucket->datalen;
            stream_bucket_append($out, $bucket);
        }
        return PSFS_PASS_ON;
    }
    public function onClose(): void {
        file_put_contents(__DIR__ . "/trace.log", "close-callback " . microtime(true) . "\n", FILE_APPEND);
        register_tick_function('req1_tick', str_repeat('T', 32));
    }
}
function req1_tick($s) {}

register_shutdown_function(function () {
    file_put_contents(__DIR__ . "/trace.log", "shutdown-fn " . microtime(true) . "\n", FILE_APPEND);
});
header_register_callback(function () {
    file_put_contents(__DIR__ . "/trace.log", "header-cb " . microtime(true) . "\n", FILE_APPEND);
});

stream_filter_register('tf85', 'TickFilter');
$fp = fopen('php://memory', 'w+');
stream_filter_append($fp, 'tf85', STREAM_FILTER_WRITE);
fwrite($fp, "data");
$GLOBALS['keep85'] = $fp;
echo "request1 body done\n";

// --- block 1: req2.php ---
<?php
file_put_contents(__DIR__."/trace.log", "req2-pid ".getmypid()." ".microtime(true)."\n", FILE_APPEND);
/* Request 2: no tick function is registered here.  ext/standard RSHUTDOWN
 * destroys the BG(user_tick_functions) llist left behind by request 1, whose
 * entries reference request-1 function table / closure memory. */
echo "request2 body done\n";
