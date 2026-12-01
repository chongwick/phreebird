// source: corpus/issues/25528.md
<?php
// a key file to sign with
$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export_to_file($key, __DIR__ . '/private.pem');

$phar = new Phar(__DIR__ . '/test.phar');
$phar->addFromString('a.txt', 'a');
$phar->setSignatureAlgorithm(Phar::OPENSSL, file_get_contents(__DIR__ . '/private.pem'));
$phar->addFromString('b.txt', 'b');
var_dump($phar->getSignature()['hash_type']);
