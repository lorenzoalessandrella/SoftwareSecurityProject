/**
 * @name Debug - Spring RequestParam parameters
 * @description Lists parameters annotated with RequestParam.
 * @kind problem
 * @problem.severity recommendation
 * @id cargo-cats/java/debug-requestparam
 */

import java

from Parameter p, Annotation a
where
  a = p.getAnAnnotation() and
  a.getType().getName() = "RequestParam"
select p, "Parametro annotato con @RequestParam: " + p.getName()
