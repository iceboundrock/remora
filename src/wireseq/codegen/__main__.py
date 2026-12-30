"""Entry point so ``python -m wireseq.codegen`` runs the drift check warning-free."""

from wireseq.codegen.fingerprint import main

raise SystemExit(main())
