// source: corpus/issues/20815.md
<?php
$ch = curl_multi_init();
unset($ch);
print "EOF\n";
