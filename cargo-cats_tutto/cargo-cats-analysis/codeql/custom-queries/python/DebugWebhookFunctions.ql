/**
 * @name Debug - requests calls in app.py
 * @description Elenca le chiamate requests.get e requests.post nel file app.py.
 * @kind problem
 * @problem.severity recommendation
 * @id cargo-cats/python/debug-requests-calls
 */

import python

from Call c, Attribute a
where
  c.getLocation().getFile().getBaseName() = "app.py" and
  a = c.getFunc() and
  a.getObject().toString() = "requests" and
  (
    a.getName() = "get" or
    a.getName() = "post"
  )
select c,
  "Chiamata requests." + a.getName() +
  " trovata con primo argomento: " + c.getArg(0).toString()