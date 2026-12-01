// source: corpus/issues/25838.md
--TEST--
PDO PgSQL a failed PDO::query() leaves a dangling running statement
--EXTENSIONS--
pdo_pgsql
--SKIPIF--
<?php
require __DIR__ . '/config.inc';
require __DIR__ . '/../../../ext/pdo/tests/pdo_test.inc';
PDOTest::skip();
?>
--FILE--
<?php

require __DIR__ . '/../../../ext/pdo/tests/pdo_test.inc';
$pdo = PDOTest::test_factory(__DIR__ . '/common.phpt');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

/* PDO::query() detaches database_object_handle from the statement before
 * destroying it, so pgsql_stmt_dtor() sees an unusable handle and skips
 * clearing H->running_stmt. The connection keeps a pointer to freed memory. */
try {
    $pdo->query('SELECT 1 / 0');
} catch (PDOException $e) {
    echo $e->getCode(), PHP_EOL;
}

/* the next lazy statement dereferences H->running_stmt in pgsql_stmt_execute() */
$pdo->setAttribute(PDO::ATTR_PREFETCH, 0);
echo $pdo->query('SELECT 43')->fetchColumn(), PHP_EOL;
?>
--EXPECT--
22012
43
