// source: corpus/issues/23923.md
<?php
$h = apache_request_headers();
echo bin2hex($h['X-L'] ?? 'none'), "\n";
