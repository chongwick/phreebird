// source: corpus/issues/23729.md
<?php
$doc = new DOMDocument();
$doc->loadXML('<root><a>1</a><b>2</b><c>3</c></root>');
$xpath = new DOMXPath($doc);
$xpath->registerNamespace('php', 'http://php.net/xpath');
$xpath->registerPhpFunctions();
$GLOBALS['xpath'] = $xpath;
$d2 = new DOMDocument(); $d2->loadXML('<other/>'); $GLOBALS['d2'] = $d2;

function evil($v = null) {
    $GLOBALS['xpath']->__construct($GLOBALS['d2']);   // frees the running context
    return 'z';
}

$xpath->evaluate('string(php:function("evil"))');
