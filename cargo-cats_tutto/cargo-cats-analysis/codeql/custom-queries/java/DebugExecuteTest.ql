/**
 * @name Debug - execute calls
 * @description Cerca chiamate a metodi che contengono execute nel testo.
 * @kind problem
 * @problem.severity recommendation
 * @id cargo-cats/java/debug-execute-text
 */

import java

from MethodCall call
where call.toString().matches("%execute%")
select call, "Chiamata che contiene execute: " + call.toString()