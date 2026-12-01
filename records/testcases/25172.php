// source: corpus/issues/25172.md
<?php
$ctx = stream_context_create(['ssl' => ['psk_client_cb' =>
    fn() => new Openssl\Psk(str_repeat('k', 32), 'id')]]);

$p = stream_socket_client('tcp://127.0.0.1:4433', $e, $s, 5, STREAM_CLIENT_CONNECT, $ctx);
if (!$p) { echo "no listener?\n"; exit(1); }
@stream_socket_enable_crypto($p, true, STREAM_CRYPTO_METHOD_TLS_CLIENT); // setup ok, handshake may fail

$s = pfsockopen('127.0.0.1', 4433);           // persistent stream
var_dump((bool)$s);
stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLS_CLIENT, $p); // shares psk_callbacks
echo "setup done\n";
// process shutdown: persistent stream close -> --refcount -> 0 -> fcc dtor on dangling closure
