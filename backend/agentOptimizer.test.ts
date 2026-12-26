import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyAgentCapability,
  compactPriorStepOutputs,
  isSimpleAgentGoal,
  resolveAgentPlanBudget,
  shouldAgentStepSearch,
} from './agentOptimizer.ts';

test('classifyAgentCapability catches local app launches including typos without false positives', () => {
  const excel = classifyAgentCapability('man open excle');
  assert.equal(excel.supported, false);
  assert.equal(excel.category, 'local_app_launch');
  assert.equal(excel.appName, 'Microsoft Excel');
  assert.equal(excel.commands?.windows, 'start excel');
  assert.equal(excel.commands?.macos, 'open -a "Microsoft Excel"');
  assert.equal(excel.commands?.linux, 'libreoffice --calc');

  const chrome = classifyAgentCapability('please launch chrom');
  assert.equal(chrome.supported, false);
  assert.equal(chrome.appName, 'Google Chrome');

  const vscode = classifyAgentCapability('open vs code');
  assert.equal(vscode.supported, false);
  assert.equal(vscode.appName, 'Visual Studio Code');

  const shutdown = classifyAgentCapability('shutdown my laptop');
  assert.equal(shutdown.supported, false);
  assert.equal(shutdown.category, 'local_os_control');

  const localFile = classifyAgentCapability('delete the file at C:\\Users\\me\\notes.txt');
  assert.equal(localFile.supported, false);
  assert.equal(localFile.category, 'local_file_access');

  // Legitimate tasks / how-to questions MUST stay supported
  assert.equal(classifyAgentCapability('How do I open Excel using Python openpyxl?').supported, true);
  assert.equal(classifyAgentCapability('Write a Python script to parse an Excel spreadsheet').supported, true);
  assert.equal(classifyAgentCapability('Audit our consistent hashing ring for failover edge cases').supported, true);
  assert.equal(classifyAgentCapability('Research SQLite vector indexes vs Pinecone').supported, true);
});

test('resolveAgentPlanBudget keeps simple goals lightweight and deep tasks bounded', () => {
  assert.equal(isSimpleAgentGoal('Summarize HTTP status codes'), true);
  const simple = resolveAgentPlanBudget('Summarize HTTP status codes');
  assert.equal(simple.maxSteps, 2);
  assert.equal(simple.planModel, 'gemini-3.5-flash-lite');
  assert.equal(simple.stepModel, 'gemini-3.5-flash-lite');
  assert.equal(simple.planThinking, 'minimal');
  assert.equal(simple.allowPageReads, false);

  const deep = resolveAgentPlanBudget('Audit our consistent hashing ring for failover edge cases and propose a benchmark');
  assert.equal(deep.maxSteps, 3);
  assert.equal(deep.planModel, 'gemini-3.5-flash-lite');
  assert.equal(deep.stepModel, 'gemini-4-hydrogen');
  assert.equal(deep.stepThinking, 'medium');
});

test('shouldAgentStepSearch prevents irrelevant web scrapes on Verification steps', () => {
  assert.equal(shouldAgentStepSearch('Web Search', 'Latest AI news', 'Search news'), true);
  assert.equal(shouldAgentStepSearch('Deep Research', 'Vector DBs', 'Compare options'), true);
  assert.equal(shouldAgentStepSearch('Code Analysis', 'Latest AI news', 'Analyze code'), false);
  assert.equal(shouldAgentStepSearch('Verification', 'Open Excel', 'Verify Environment Capabilities'), false);
  assert.equal(shouldAgentStepSearch('Verification', 'Latest 2026 LLM benchmarks', 'Verify sources'), true);
});

test('compactPriorStepOutputs strips redundant Verification boilerplate and enforces total char cap', () => {
  const raw = [
    { title: 'Step 1', output: `${'A'.repeat(1200)}\n---\n**Verification**\nAssumptions checked...` },
    { title: 'Step 2', output: `${'B'.repeat(1200)}\n### Verification\nMath N/A` },
    { title: 'Step 3', output: `${'C'.repeat(1200)}` },
    { title: 'Step 4', output: `${'D'.repeat(1200)}` },
  ];
  const compacted = compactPriorStepOutputs(raw, 1800, 3);
  assert.equal(compacted.length, 3);
  assert.equal(compacted[0].title, 'Step 2');
  const totalChars = compacted.reduce((sum, item) => sum + item.title.length + item.output.length, 0);
  assert.ok(totalChars <= 1850, `Expected bounded chars <= 1850, got ${totalChars}`);
  assert.ok(!compacted.some((c) => c.output.includes('Assumptions checked')));
});
