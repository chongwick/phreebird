// source: corpus/issues/20107.md
<?php
$v_6703 = 'https://username:password@example.com:8080/path?q=r#fragment';
$v_6704 = new Uri\Rfc3986\Uri($v_6703,);
$v_7756 = 4;
$v_7757 = 1086849124;
$v_7758 = 133;
$v_7759 = mhash($v_7756,$v_7757,$v_7758,);
$v_7760 = var_dump($v_7759,);
$v_6705 = var_dump($v_7760,);
$v_7752 = 'hash';
$v_7753 = new ReflectionExtension($v_7752,);
$v_6707 = new Uri\WhatWg\Url($v_7753,);
