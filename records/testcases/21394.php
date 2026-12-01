// source: corpus/issues/21394.md
<?php
$dom = new DOMDocument;
$attributes = $dom->documentElement->attributes;
sscanf("2147483647", '%d', $int);
$data = 'a b=c d';
$fd = fopen('php://temp', 'w+');
fwrite($fd, $data);
$resources = get_resources();
fclose(end($resources));
