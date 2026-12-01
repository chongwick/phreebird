// source: corpus/issues/20183.md
class A {
    function __destruct() {
        // Store dangling pointer in EG(opline_before_exception)
        eval('try { throw new Error(); } catch (Error $e) {}');
        debug_print_backtrace();
    }
}

B::$b = new A;
