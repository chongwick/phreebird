// source: corpus/issues/23418.md [candidate 1/2]
<?php
$phar = __DIR__ . '/base.phar';
@unlink($phar);
$p = new Phar($phar);
$p->addFromString('x.txt', 'x');
$p->setStub('<?php __HALT_COMPILER(); ?>');
unset($p);

@mkdir(__DIR__ . '/mnt/s2', 0777, true);

$p = new Phar($phar);
Phar::mount('phar://' . $phar . '/m', __DIR__ . '/mnt');
$p['m/s2/'];
