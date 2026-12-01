// source: corpus/issues/21221.md
<?php

$f = fopen('php://temp', 'r+b');
$resources = get_resources();
$resource = end($resources);
fclose($resource);
