// source: corpus/issues/22554.md [candidate 2/5]
<?php

$doc = new DOMDocument();
$doc->loadXML('<root><a><x>1</x></a><b><x>2</x></b><c><x>3</x></c></root>');
$root = $doc->documentElement;

$xpath = new DOMXPath($doc);
$xpath->registerNamespace('php', 'http://php.net/xpath');
$xpath->registerPHPFunctions(['trigger_uaf']);

$call_count = 0;
function trigger_uaf($nodes) {
    global $root, $call_count;
    $call_count++;

    // On the 2nd call (while XPath is still evaluating other nodes),
    // remove <a> which frees its <x> child that XPath already found
    if ($call_count == 2) {
        $a = $root->firstChild;
        if ($a && $a->nodeType === XML_ELEMENT_NODE) {
            $root->removeChild($a);
            // $a goes out of scope -> refcount drops to 0
            // -> dom_objects_free_storage -> php_libxml_node_free_resource
            // -> php_libxml_node_free_list frees <x> child (no PHP ref)
            // BUT libxml2 XPath already has <x> in its nodeTab!
        }
    }
    return "1";
}

// //x selects all <x> elements. The predicate calls trigger_uaf() for each.
// During filtering, the callback frees an <x> node -> UAF when processing results
$result = $xpath->query('//x[php:functionString("trigger_uaf", .)]');
echo "Result: " . $result->length . "\n";
