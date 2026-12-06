// source: corpus/issues/22554.md [candidate 3/5]
<?php
$doc = new DOMDocument();
$doc->loadXML('<root><aaa>A</aaa><bbb>B</bbb><ccc>C</ccc></root>');

$xpath = new DOMXPath($doc);
$xpath->registerNamespace('php', 'http://php.net/xpath');
$xpath->registerPhpFunctions();

$call = 0;

function cb($nodes) {
    global $doc, $call;
    $call++;
    if ($call == 2) {
        // 2nd callback: context node is <aaa>.
        // <bbb>, <ccc>, text nodes have _private==NULL
        // (wrappers from previous callbacks already destroyed).
        // textContent setter frees them via dom_remove_all_children.
        $doc->documentElement->textContent = "X";
    }
    return true;
}

// XPath predicate calls cb() for each node.
// After cb() frees <bbb>, XPath engine reads freed <bbb> -> UAF.
$xpath->query('//node()[php:function("cb", .)]');
