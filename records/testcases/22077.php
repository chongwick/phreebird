// source: corpus/issues/22077.md
<?php
$document = new DOMDocument;
$xpath = new DOMXPath($document);
$xpath->registerNamespace("my", "my.ns");
$xpath->registerPHPFunctionNS('my.ns', 'include', function(): DOMElement {
    $includedDocument = new DOMDocument;
    $includedDocument->loadXML('<root><uaf/><node/><uaf/></root>');
    return $includedDocument->documentElement;
});

$nodeset = $xpath->query('my:include()/uaf');
$node = $nodeset->item(0);
var_dump($node->ownerDocument->saveXML());
