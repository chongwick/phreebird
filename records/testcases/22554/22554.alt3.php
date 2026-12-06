// source: corpus/issues/22554.md [candidate 4/5]
<?php
class DOMKiller {
    public $doc;
    public function __destruct() {
        if ($this->doc && $this->doc->documentElement) {
            while ($this->doc->documentElement->firstChild) {
                $this->doc->documentElement->removeChild(
                    $this->doc->documentElement->firstChild
                );
            }
        }
    }
}

$doc = new DOMDocument();
$doc->loadXML('<root><item>1</item><item>2</item><item>3</item></root>');

$killer = new DOMKiller();
$killer->doc = $doc;

$xpath = new DOMXPath($doc);
$xpath->registerNamespace("php", "http://php.net/xpath");
$xpath->registerPhpFunctions();

function gc_nuke($nodes) {
    global $killer;
    $killer = null;       // Make DOMKiller garbage
    gc_collect_cycles();  // Force GC -> __destruct -> remove all children -> free xmlNodes
    return "ok";
}

// Crashes: GC-triggered destructor frees xmlNodes while XPath is
// still iterating the nodeset to fetch callback arguments
$xpath->query('//item[php:function("gc_nuke", .)]');
