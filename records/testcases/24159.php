// source: corpus/issues/24159.md
<?php
try {
$db = new SQLite3(':memory:');
$db->exec('CREATE TABLE t (a INTEGER)');
$db->exec('INSERT INTO t VALUES (1)');
$db->createAggregate('agg', function ($context, $rows, $a) use (&$db, &$reported) {
if (!$reported) {
try {
var_dump($db->close());
} catch (Throwable $e) {
}
}
}, function ($context, $rows) {
}, 1);
$db = $db->prepare('SELECT agg(a) FROM t');
$res = $db->execute();
} catch (\Throwable $_ffl_e) {}
