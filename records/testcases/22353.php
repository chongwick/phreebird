// source: corpus/issues/22353.md
<?php
 
$doc = new DOMDocument;
$doc->loadXML(<<<'XML'
<?xml version="1.0"?>
<!DOCTYPE books [
<!NOTATION myNotation SYSTEM "test.dtd">
]>
<container/>
XML);
$notation = $doc->doctype->notations[0];
$doc->removeChild($doc->doctype);

var_dump(get_defined_vars());
