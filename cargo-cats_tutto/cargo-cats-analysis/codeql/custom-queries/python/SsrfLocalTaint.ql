/**
 * @name Cargo Cats - SSRF local taint
 * @description Verifica se la variabile url raggiunge il primo argomento di requests.get/post.
 * @kind problem
 * @problem.severity warning
 * @id cargo-cats/python/ssrf-local-taint
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking

predicate isUrlSource(Name source) {
  source.getLocation().getFile().getBaseName() = "app.py" and
  source.getId() = "url"
}

predicate isRequestsUrlSink(Expr sink) {
  exists(Call c, Attribute a |
    c.getLocation().getFile().getBaseName() = "app.py" and
    a = c.getFunc() and
    a.getObject().toString() = "requests" and
    (
      a.getName() = "get" or
      a.getName() = "post"
    ) and
    sink = c.getArg(0)
  )
}

from Name source, Expr sink
where
  isUrlSource(source) and
  isRequestsUrlSink(sink) and
  TaintTracking::localTaint(
    DataFlow::exprNode(source),
    DataFlow::exprNode(sink)
  )
select sink,
  "Taint locale: la variabile '" + source.getId() +
  "' raggiunge il primo argomento di una chiamata requests.get/post."