/**
 * @name Debug - frontgate minimal database
 * @description Verifica se CodeQL vede ApiController e SecurityConfig nel database minimale.
 * @kind problem
 * @problem.severity recommendation
 * @id cargo-cats/java/debug-frontgate-minimal
 */

import java

from Class c
where
  c.getName() = "ApiController" or
  c.getName() = "SecurityConfig"
select c, "Classe trovata nel database minimale: " + c.getName()