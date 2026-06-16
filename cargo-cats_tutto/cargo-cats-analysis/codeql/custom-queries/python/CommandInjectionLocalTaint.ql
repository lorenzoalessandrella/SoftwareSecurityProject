/**
 * @name Cargo Cats - OS command injection local taint
 * @description Verifica se la variabile url influenza la variabile command nel webhookservice.
 * @kind problem
 * @problem.severity warning
 * @id cargo-cats/python/command-injection-local-taint
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking

predicate isUrlSource(Name source) {
  source.getLocation().getFile().getBaseName() = "app.py" and
  source.getId() = "url"
}

predicate isCommandSink(Name sink) {
  sink.getLocation().getFile().getBaseName() = "app.py" and
  sink.getId() = "command"
}

from Name source, Name sink
where
  isUrlSource(source) and
  isCommandSink(sink) and
  TaintTracking::localTaint(
    DataFlow::exprNode(source),
    DataFlow::exprNode(sink)
  )
select sink,
  "Taint locale: la variabile '" + source.getId() +
  "' influenza la variabile '" + sink.getId() +
  "', poi usata per costruire il comando di sistema."