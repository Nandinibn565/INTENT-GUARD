
# INTENT-GUARD — Person 1 Technical Summary

## 1. Project Overview

INTENT-GUARD is a security-oriented system designed to
help AI coding agents operate according to user intent,
permissions, prohibitions, and scope restrictions.

Person 1 is responsible for Intent Intelligence and
Policy Engineering.

The implementation converts natural-language user
instructions into structured policy information and
provides supporting review, audit, and explanation
reports.

The module does not make final authorization decisions
or execute actions.

## 2. Person 1 Responsibilities

The implementation covers:

- User intent extraction
- Structured intent parsing using Gemini
- Policy generation
- Explicit permission verification
- Prohibition and constraint extraction
- Ambiguity detection
- Permission evidence tracking
- Policy validation and review
- Policy evidence auditing
- Human-readable policy explanations
- Automated evaluation and regression testing

## 3. Technology Stack

Language: Python

Development environment: Visual Studio Code

Version control: Git and GitHub

LLM integration: Google Gemini through google-genai

Data validation: Pydantic

Configuration: python-dotenv

Testing framework: Python unittest

Data formats: JSON and Python dictionaries

## 4. Core Modules

### intent/intent_extractor.py

Provides basic intent and restriction extraction.

### intent/intent_schema.py

Defines the structured policy template, including
goals, explicit permissions, prohibitions, restrictions,
confirmation requirements, and ambiguities.

### intent/llm_intent_parser.py

Uses Gemini to transform natural-language instructions
into structured intent information.

### intent/permission_extractor.py

Provides rule-based extraction of permission language.

### intent/permission_evidence.py

Extracts candidate supporting phrases for claimed
explicit permissions.

Candidate evidence is not proof of authorization.

### intent/constraint_extractor.py

Identifies supported prohibition patterns, scope
restrictions, and confirmation requirements.

### intent/ambiguity_detector.py

Detects selected vague or underspecified instructions.

### intent/policy_generator.py

Combines extracted information to generate policies.
Includes validation of permission claims and functions
that return review, audit, and explanation results.

### intent/policy_review.py

Validates policy structure and reports conflicts,
ambiguities, confirmation requirements, and scope
restrictions.

### intent/policy_audit.py

Builds action traces that connect permission claims
with candidate evidence and policy restrictions.

### intent/policy_explainer.py

Creates readable descriptions of policy actions,
supporting evidence, and security warnings.

## 5. End-to-End Architecture

Original user instruction
        |
        v
LLM intent parsing and rule-based extraction
        |
        v
Permission and constraint checks
        |
        v
Structured policy generation
        |
        +--> Policy Review
        |
        +--> Evidence Audit
        |
        +--> Policy Explanation
        |
        v
Four-output result for downstream evaluation

The primary integrated function is:

generate_policy_with_review_audit_and_explanation()

It returns four sections:

- policy
- review
- audit
- explanation

The review, audit, and explanation components return
authorization_decision = NOT_EVALUATED.

Actual authorization and enforcement are separate
responsibilities of the downstream authorization engine.

## 6. Evaluation Methodology

The evaluation uses nine predefined scenarios stored in:

tests/day11_policy_cases.json

Gemini responses are simulated using mocked clients.

Each scenario specifies an expected successful policy
or an expected rejection.

Successful policies are checked against selected
expected fields and report invariants.

The evaluation records whether the observed outcome
matches the test expectation.

## 7. Day 13 Evaluation Results

Evaluation dataset: 9 scenarios

Scenarios passed: 9

Scenarios failed: 0

Pass rate on the fixed evaluation dataset: 100%

Evaluation mode: Mocked end-to-end pipeline

Real Gemini network calls: 0

Detailed results:

reports/day13_evaluation.json

These results show that the tested implementation
matched its expected outcomes on this dataset.
They do not establish general real-world accuracy.

## 8. Performance and Repeatability Results

Total scenarios: 9

Repeatable scenarios: 9

Measured runs: 90

Warm-up runs: 18

Total pipeline evaluations: 108

Benchmark mode: Mocked pipeline

Functional outcome repeatability: 9/9 scenarios

Detailed performance measurements:

reports/day13_benchmark.json

The benchmark records per-scenario mean, median,
minimum, and maximum processing times in milliseconds.

These timings measure the local mocked pipeline and
exclude real Gemini network latency.

## 9. Security Validation

Automated tests cover selected cases involving:

- Unsupported permission claims
- Conflicting permissions and prohibitions
- Conditional permission language
- Confirmation requirements
- Ambiguous instructions
- Scope restrictions
- Malformed policy structures
- Selected path traversal patterns
- Missing candidate permission evidence
- Consistency of review, audit, and explanation data
- Prevention of authorization decisions by reporting
  components

The complete project test suite passed during
Day 13 development.

## 10. Known Limitations

1. Natural-language interpretation is not guaranteed
   to be correct for all instructions.

2. Rule-based permission evidence extraction may miss
   valid permissions or misinterpret complex wording.

3. A matching candidate evidence phrase does not
   independently prove that an action is authorized.

4. Some contradictory instructions and approval
   conditions may not be detected.

5. Scope validation does not enforce actual filesystem
   access boundaries. Runtime enforcement must handle
   canonical paths, symlinks, and resource access.

6. The current evaluation runner treats any ValueError
   as a rejection. A future improvement should
   distinguish intended security rejections from
   unrelated validation errors.

7. Mocked evaluation results do not measure actual
   Gemini accuracy, network latency, or production
   performance.

8. The human-attention flag is advisory. A false value
   must never be interpreted as authorization.

9. Untrusted repository content must not be treated
   as a source of user permission.

## 11. Reproducing the Results

From the INTENT-GUARD project root, run:

    python -m unittest discover -s tests -v

Generate the evaluation report:

    python day13_evaluation.py

Generate the performance benchmark:

    python day13_benchmark.py

The generated JSON reports are saved in the reports
folder.

## 12. Integration Boundary

Person 1 provides structured policies and supporting
reports to other INTENT-GUARD components.

The downstream authorization engine must independently
evaluate each requested action against user intent,
permissions, prohibitions, approvals, and resource scope.

No policy review, audit, or explanation output should
be treated as automatic permission to execute an action.

## 13. Conclusion

The Person 1 implementation provides a tested policy
processing pipeline with structured generation,
permission evidence tracking, policy review, auditing,
and explanations.

The nine-scenario evaluation and repeatability benchmark
passed under simulated Gemini responses.

The module is suitable for further team integration
and testing, subject to the documented security and
evaluation limitations.
