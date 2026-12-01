// source: corpus/issues/25923.md (trigger.php)
<?php
/* Cluster 82: generator parked on `yield from [U,1]`.  After current() and
 * one next(), U is held only by generator->values.  Dropping the generator
 * runs zend_generator_dtor_storage: it caches ex, destroys values, U's
 * __destruct re-enters Generator::next() via WeakReference, resume reaches
 * the delegated-value failure path and closes/frees execute_data, then
 * dtor_storage dereferences the stale ex. */
class U {
    public $wr;
    public function __destruct() {
        $g = $this->wr->get();
        if ($g) {
            try {
                $g->next();
            } catch (Throwable $e) {
            }
        }
    }
}
function gen() {
    yield from [new U, 1];
}
$g = gen();
$u = $g->current();
$u->wr = WeakReference::create($g);
$g->next();
unset($u);
unset($g);
