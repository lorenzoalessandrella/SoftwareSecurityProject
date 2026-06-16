/**
 * @name Cargo Cats - SQL injection local taint
 * @description Verifica se i parametri creditCard e shipmentId influenzano le variabili SQL insertSql e updateSql.
 * @kind problem
 * @problem.severity warning
 * @id cargo-cats/java/sql-injection-local-taint
 */

import java
import semmle.code.java.dataflow.DataFlow::DataFlow
import semmle.code.java.dataflow.TaintTracking

predicate isPaymentInput(VarAccess source) {
  source.getLocation().getFile().getBaseName() = "PaymentController.java" and
  (
    source.getVariable().getName() = "creditCard" or
    source.getVariable().getName() = "shipmentId"
  )
}

predicate isDynamicSqlVariable(VarAccess sink) {
  sink.getLocation().getFile().getBaseName() = "PaymentController.java" and
  (
    sink.getVariable().getName() = "insertSql" or
    sink.getVariable().getName() = "updateSql"
  )
}

from VarAccess source, VarAccess sink
where
  isPaymentInput(source) and
  isDynamicSqlVariable(sink) and
  TaintTracking::localTaint(
    DataFlow::exprNode(source),
    DataFlow::exprNode(sink)
  )
select sink,
  "Taint locale: il parametro '" + source.getVariable().getName() +
  "' raggiunge la variabile SQL dinamica '" + sink.getVariable().getName() + "'."