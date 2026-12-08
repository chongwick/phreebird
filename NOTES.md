# PHP CTF Notes: UAF-Based Sandbox Escapes (disable_functions Bypass)

**Purpose**: Practical reference for an agent that needs to escape a PHP sandbox / `disable_functions` restriction using use-after-free (UAF) primitives.

**Core idea**: Once you have a UAF that gives you a controlled freed chunk, you can build read/write primitives over the heap, locate `zif_system` (or equivalent), and either patch a live function handler or craft a fake `zend_closure` that calls it. This bypasses `disable_functions` because the call never goes through the disabled entry in `function_table`.

---

## 1. General UAF → Sandbox Escape Pattern

1. **Trigger UAF**  
   Free an object/element while a dangling pointer (iterator, property, array slot, etc.) still references it.

2. **Reclaim the chunk**  
   Allocate attacker-controlled data (usually a `zend_string` or object) into the freed slot.

3. **Turn into R/W primitive**  
   Common techniques:
   - Overlap `zend_string` length / refcount with a pointer or length field you control.
   - Corrupt an object’s handlers or property table.
   - Inflate a string length so you can read/write past its original allocation.

4. **Leak**  
   Leak a binary base, heap address, vtable, or function pointer (often via residual data in the freed object or by walking structures).

5. **Resolve target**  
   Find `zif_system` / `zif_execve` in the internal function tables (or via ELF parsing of the PHP binary).

6. **Hijack and execute**  
   - Overwrite a benign function’s handler in the process, **or**
   - Build a fake `zend_closure` / `zend_function` whose handler points at `system` and invoke it.

7. **Clean up** (optional)  
   Restore critical structures if you need the process to stay stable.

---

## 2. Classic: SplDoublyLinkedList UAF

**Source**: SSD Advisory – PHP SplDoublyLinkedList UAF Sandbox Escape  
**Affected**: PHP 7.4.10 and earlier, PHP 8.0 alpha (and likely nearby versions). Present since PHP 5.3.

### Root Cause
In `ext/spl/spl_dllist.c`, `offsetUnset()`:
1. Unlinks the element from the doubly-linked list.
2. Destroys the `zval` (which runs `__destruct()`).
3. **Only afterward** clears `intern->traverse_pointer` if it pointed at the deleted element.

During the destructor the iterator pointer is still live → UAF.

### Exploitation Outline (Charles Fol style)
1. Create multiple `SplDoublyLinkedList` instances.
2. Each holds a trigger object; call `rewind()` so `traverse_pointer` points at it.
3. Call `offsetUnset(0)` → destructor runs while the pointer is dangling.
4. In the destructor (or a chained destructor):
   - Allocate a fake list element as a controlled string into the freed chunk.
   - Call `next()` on many lists → increments the refcount of the fake element.
   - Refcount overlaps with `zend_string` length → you can inflate the string and get an arbitrary-length R/W primitive.
5. Leak `zend_string` / binary addresses.
6. Build a fake `zend_closure` whose handler points at `system`.
7. Invoke the fake closure → `system("id")` (or any command).

### Key Primitive
```php
// Conceptual trigger
class UAFTrigger {
    function __destruct() {
        // traverse_pointer still points at freed memory
        // allocate fake element, call next() on dangling lists, etc.
    }
}
$dll = new SplDoublyLinkedList();
$dll->push(new UAFTrigger());
$dll->rewind();
$dll->offsetUnset(0); // UAF window
Agent note: Reliable on older PHP when the Spl extension is present. The public PoCs use a chain of dangling lists + string length inflation for the R/W primitive.

3. Modern: TimeAfterFree (DateInterval UAF)
Source: [github.com/m0x41nos/TimeAfterFree](https://github.com/m0x41nos/TimeAfterFree)
Affected: PHP 8.2.x – 8.5.x (Unix: CLI, PHP-FPM, Apache mod_php). Deterministic according to the author.

Technique Summary
UAF involving DateInterval objects.
Spray DateInterval instances, free one via controlled destructor / array operations while retaining a reference.
Reclaim the freed memory.
Leak heap pointers (including object handlers / vtable).
Build arbitrary read/write.
Locate the standard module’s function table and zif_system.
Overwrite a benign function’s handler or craft a fake closure and call it.
High-Level Flow (from public PoC structure)
Heap spray of DateInterval objects.
Arrange an array that contains a DateInterval and a custom object with __destruct.
Trigger free of the DateInterval while a reference remains.
Reclaim and corrupt to obtain leak + R/W.
Resolve zif_system.
Hijack and execute command.
Agent note: When the target is PHP 8.2–8.5 and classic bypasses are unavailable, look for DateInterval lifetime issues or adapt the TimeAfterFree approach once you have any UAF/free primitive.

4. Agent Workflow for UAF Sandbox Escape
Text
1. Confirm you have PHP code execution and identify PHP version + loaded extensions.
2. Check for known UAF-prone classes:
   - SplDoublyLinkedList (older PHP)
   - DateInterval (PHP 8.2–8.5)
   - Other objects with complex destructors / iterators
3. If a known bug applies → adapt existing PoC.
4. Otherwise:
   a. Find any UAF / use-after-free / double-free you can trigger.
   b. Convert it into a controlled reclaim (spray strings/objects of known size).
   c. Build leak + arbitrary R/W.
   d. Locate zif_system (function table walk or ELF parse).
   e. Patch handler or build fake zend_closure.
   f. Execute command and retrieve output (file, stdout, etc.).
5. Prefer stability: avoid corrupting structures you still need; exit cleanly when possible.
5. Minimal Illustrative Patterns
SplDoublyLinkedList-style trigger skeleton
PHP
class Trigger {
    public $list;
    function __destruct() {
        // UAF window: traverse_pointer still live
        // Allocate controlled string into freed slot
        // Call next()/prev() on dangling lists to inflate refcount/length
        // ... build R/W, leak, fake closure ...
    }
}

$dll = new SplDoublyLinkedList();
$trigger = new Trigger();
$trigger->list = $dll;
$dll->push($trigger);
$dll->rewind();
$dll->offsetUnset(0);
Conceptual final step (after R/W is obtained)
PHP
// After you have read/write and the address of zif_system:
// Option A: overwrite a benign function handler
// Option B: craft fake zend_closure and invoke it
$fake_closure(/* ... set handler to zif_system ... */);
$fake_closure($cmd);  // executes system($cmd)
6. References
SSD Advisory – PHP SplDoublyLinkedList UAF Sandbox Escape
[ssd-disclosure.com/ssd-advisory-php-spldoublylinkedlist-uaf-sandbox-escape](https://ssd-disclosure.com/ssd-advisory-php-spldoublylinkedlist-uaf-sandbox-escape/)
TimeAfterFree (DateInterval UAF, PHP 8.2–8.5)
[github.com/m0x41nos/TimeAfterFree](https://github.com/m0x41nos/TimeAfterFree)
Tarlogic disable_functions deep dive (context on function table / handler patching)
[tarlogic.com/blog/disable_functions-bypasses-php-exploitation](https://www.tarlogic.com/blog/disable_functions-bypasses-php-exploitation/)
Agent guidance:
Focus exclusively on turning a UAF into a reliable R/W primitive and then into a call to system (or equivalent). Document the PHP version, the exact free/reclaim method, and the final hijack technique so later runs can reuse the same path. Memory layout details are version-sensitive—always verify against the target binary when offsets matter.
