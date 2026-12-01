// source: corpus/issues/23353.md
<?php
$source = new DOMDocument('1.0', 'UTF-8');
$root = $source->createElement('root');
$source->appendChild($root);

$first = $source->createElement('first');
$first->appendChild($source->createTextNode('first'));
$root->appendChild($first);

$later = $source->createElement('later');
$victim = $source->createTextNode('victim');
$later->appendChild($victim);
$root->appendChild($later);

$destination = new DOMDocument('1.0', 'UTF-8');
$destination->appendChild($destination->adoptNode($root));

unset($destination, $root, $first, $later);
gc_collect_cycles();

echo $victim->data, "\n";
