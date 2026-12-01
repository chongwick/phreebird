// source: corpus/issues/20837.md
<?php
register_shutdown_function(function () {
    ob_start(function () { });
});

ob_start(function () {
    ob_start();
}, 1);

echo "x";
