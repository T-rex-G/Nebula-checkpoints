'use strict';

const assert = require('node:assert/strict');

function checkJavaFeasibility(analyseCFamily) {
  const calls = {
    'SEC-001': 'statement.executeQuery("SELECT title FROM catalog ORDER BY " + value);',
    'SEC-011': 'Runtime.getRuntime().exec("catalog " + value);',
    'SEC-022': 'new File("/catalog", value);',
    'SEC-033': 'response.getWriter().print("<p>" + value + "</p>");'
  };
  function check(rule, body, verdict, message) {
    const path = 'src/Catalog.java';
    const lines = [
      'import jakarta.servlet.http.HttpServletResponse;',
      'import org.springframework.web.bind.annotation.*;',
      'import java.sql.Statement;',
      'import java.io.File;',
      '@RestController class Catalog {',
      '  boolean next() { return System.nanoTime() > 0; }',
      '  @GetMapping("/catalog")',
      '  void read(@RequestParam String key, HttpServletResponse response, Statement statement) throws Exception {',
      '    response.setContentType("text/html");',
      ...body,
      calls[rule], '  }', '}'
    ];
    const flows = analyseCFamily([{ path, text: lines.join('\n') }]).flows;
    const sinkLine = lines.indexOf(calls[rule]) + 1;
    assert.deepEqual(flows.map(f => [f.rule, f.line, f.verdict]), verdict ? [[rule, sinkLine, verdict]] : [], message);
    if (verdict) assert.equal(flows[0].trace[0].line, 8, 'retain the request parameter as the source');
  }
  for (const [rule, active, inactive] of [
    ['SEC-001', '(offset * 3 - 1) == 14', '(offset * 3 - 1) == 15'],
    ['SEC-011', '(-11 / offset == -2) && (-11 % offset == -1)', '(-11 / offset == -3) || (-11 % offset == 4)'],
    ['SEC-022', 'offset + 2147483647 < 0', 'offset + 2147483647 > 0'],
    ['SEC-033', 'offset < 6 && (9 % 4 == 1)', 'offset < 5 || (9 % 4 == 0)']
  ]) {
    const choice = test => ['int offset = 5;', 'String value = ' + test + ' ? key : "summary";'];
    check(rule, choice(active), 'confirmed', 'the feasible arm carries the request parameter');
    check(rule, choice(inactive), null, 'the feasible arm selects a fixed string');
  }
  const reassigned = ['int choice = 8;', 'choice = 2;', 'String value = "summary";'];
  check('SEC-001', [...reassigned, 'if (choice == 2) { value = key; } else { value = "summary"; }'],
    'confirmed', 'the condition uses the most recent assignment');
  check('SEC-001', [...reassigned, 'if (choice == 2) { value = "summary"; } else { value = key; }'],
    null, 'a previous assignment cannot select an infeasible branch');
  const switchHead = ['int choice = 10 % 4;', 'String value = "summary";', 'switch (choice) {'];
  check('SEC-022', [...switchHead, 'case 2: value = "notes";', 'case 3: value = key; break;', 'default: value = "report";', '}'],
    'confirmed', 'a selected case can fall through to the next assignment');
  check('SEC-022', [...switchHead, 'case 2: value = key;', 'case 3: value = "notes"; break;', 'default: value = key;', '}'],
    null, 'fallthrough overwrites the tainted value before the break');
  check('SEC-033', ['int choice = 2;', 'String value = key;', 'if (choice > 1) { return; }'],
    null, 'an unconditional return prevents the sink from executing');
  check('SEC-033', ['String value = "summary";', 'if (next()) { value = key; return; }'],
    null, 'an arm that returns contributes no reaching definition at the sink');
  check('SEC-011', ['String value = next() ? key : "summary";'],
    'needs-validation', 'an unknown predicate leaves both possible values live');
}

module.exports = { checkJavaFeasibility };
