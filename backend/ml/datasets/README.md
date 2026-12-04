# ScamShield India — Dataset

## Purpose
Evaluate scam-like and legitimate message classification.

## Labels
- 1: Scam-like message
- 0: Legitimate message

## Data provenance
Initial examples are synthetic and manually authored for software
development. They are not verified reports of actual fraud.

## Planned partitions
- development.jsonl: Used for rule development and model training.
- holdout.jsonl: Reserved for final evaluation.

## Important evaluation rules
1. Never train on holdout examples.
2. Never tune detection rules using holdout results.
3. Keep duplicate and near-duplicate messages in the same partition.
4. Record dataset version and evaluation date.
5. Report class counts and confusion-matrix metrics.
6. Do not describe synthetic benchmark performance as real-world accuracy.

## Record format
Each JSONL record contains:
- id
- text
- label
- category
- language
- source_type

All initial synthetic records must use source_type: synthetic.
