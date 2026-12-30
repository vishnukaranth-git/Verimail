import argparse
import json

from app.ml.dataset import load_dataset
from app.ml.training import report_as_dict, save_model, train_model


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate a VeriMail TF-IDF and Logistic Regression model")
    parser.add_argument("--csv", required=True, help="Path to a reviewed, labelled CSV dataset")
    parser.add_argument("--output", default="models/verimail.joblib", help="Versioned model artifact output path")
    parser.add_argument("--version", required=True, help="Human-managed model version, for example 2026.01")
    parser.add_argument("--threshold", type=float, default=0.65, help="Suspicious probability cutoff; higher favors precision")
    parser.add_argument("--test-size", type=float, default=0.25, help="Stratified held-out evaluation fraction")
    args = parser.parse_args()

    loaded = load_dataset(args.csv)
    bundle, report = train_model(loaded.records, version=args.version, threshold=args.threshold, test_size=args.test_size)
    target = save_model(bundle, args.output)
    output = report_as_dict(report)
    output["artifact_path"] = str(target)
    output["skipped_rows"] = loaded.skipped_rows
    output["dataset_issues"] = list(loaded.issues)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
