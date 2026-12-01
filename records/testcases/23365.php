// source: corpus/issues/23365.md (2 blocks)

// --- block 0: block_0.php ---
<?php

$document = new DOMDocument();
$root = $document->appendChild($document->createElement('root'));
$text = $root->appendChild($document->createTextNode('self-insertion'));

// Use the same attached DOMText as both the child and insertion reference.
$root->insertBefore($text, $text);

// Reattach the corrupted node so document teardown traverses it.
$root->appendChild($text);

unset($text, $root, $document);

// --- block 1: block_1.php ---
<?php

$d = new DOMDocument();
$d->loadXML('<root><p>solo</p></root>');
$p = $d->getElementsByTagName('p')->item(0);
$t = $p->firstChild;
$p->insertBefore($p->firstChild, $p->lastChild);
$p->appendChild($t);

unset($t, $p, $d);
