/**
 * @name Cargo Cats - SQL injection taint analysis
 * @description Tracks Spring @RequestParam values flowing into JdbcTemplate.execute.
 * @kind path-problem
 * @problem.severity warning
 * @precision medium
 * @id cargo-cats/java/sql-injection-taint
 */

import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dataflow.TaintTracking

module CargoCatsSqlInjectionConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(Parameter p |
      source.asParameter() = p and
      p.getAnAnnotation().getType()
        .hasQualifiedName("org.springframework.web.bind.annotation", "RequestParam")
    )
  }

  predicate isSink(DataFlow::Node sink) {
    exists(MethodCall call |
      call.getMethod()
        .hasQualifiedName("org.springframework.jdbc.core", "JdbcTemplate", "execute") and
      sink.asExpr() = call.getArgument(0)
    )
  }
}

module CargoCatsSqlInjectionFlow =
  TaintTracking::Global<CargoCatsSqlInjectionConfig>;

import CargoCatsSqlInjectionFlow::PathGraph

from CargoCatsSqlInjectionFlow::PathNode source,
     CargoCatsSqlInjectionFlow::PathNode sink
where CargoCatsSqlInjectionFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Tainted data from a Spring @RequestParam reaches JdbcTemplate.execute."
