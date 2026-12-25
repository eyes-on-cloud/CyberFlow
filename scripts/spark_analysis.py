import csv
import os
import sys
from pathlib import Path
import argparse
ROOT_DIR = Path(__file__).resolve().parent.parent
PYTHON_EXE = sys.executable

os.environ["PYSPARK_PYTHON"] = PYTHON_EXE
os.environ["PYSPARK_DRIVER_PYTHON"] = PYTHON_EXE

from pyspark.sql import SparkSession
from pyspark.sql.functions import (
    col, count, sum as spark_sum, avg, desc
)

# Command-line configuration
parser = argparse.ArgumentParser(description="CyberFlow PySpark Analysis")

parser.add_argument(
    "--input",
    type=Path,
    default=ROOT_DIR / "exports" / "flows.csv",
    help="Path to the network flows CSV file"
)

parser.add_argument(
    "--output",
    type=Path,
    default=ROOT_DIR / "exports" / "spark_analysis",
    help="Directory for Spark analytical results"
)

args = parser.parse_args()

INPUT_FILE = args.input
OUTPUT_DIR = args.output

if not INPUT_FILE.is_absolute():
    INPUT_FILE = ROOT_DIR / INPUT_FILE

if not OUTPUT_DIR.is_absolute():
    OUTPUT_DIR = ROOT_DIR / OUTPUT_DIR
def save_spark_dataframe(dataframe, output_file):
    """Save Spark results using Python CSV, avoiding Hadoop output writers."""
    rows = dataframe.collect()

    output_file.parent.mkdir(parents=True, exist_ok=True)

    with open(output_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(dataframe.columns)

        for row in rows:
            writer.writerow(row)

    print(f"Saved: {output_file}")

if not INPUT_FILE.exists():
    raise FileNotFoundError(f"Flow dataset not found: {INPUT_FILE}")

spark = (
    SparkSession.builder
    .appName("CyberFlow-Big-Data-Analysis")
    .master("local[*]")
    .config("spark.pyspark.python", PYTHON_EXE)
    .config("spark.pyspark.driver.python", PYTHON_EXE)
    .config("spark.sql.shuffle.partitions", "4")
    .getOrCreate()
)

spark.sparkContext.setLogLevel("ERROR")

try:
    print("\n========== CYBERFLOW BIG DATA ANALYSIS ==========")

    # 1. Load network-flow data into a Spark DataFrame
    df = (
        spark.read
        .option("header", True)
        .option("inferSchema", True)
        .csv(str(INPUT_FILE))
    )

    print("\n1. DATASET INFORMATION")
    print("Total flows:", df.count())
    print("Total columns:", len(df.columns))
    print("Columns:", df.columns)

    required = [
        "protocol", "packet_count", "byte_count",
        "src_ip", "dst_port"
    ]

    missing = [name for name in required if name not in df.columns]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    # 2. Protocol distribution
    print("\n2. PROTOCOL DISTRIBUTION")

    protocol_stats = (
        df.groupBy("protocol")
        .agg(
            count("*").alias("flow_count"),
            spark_sum("packet_count").alias("total_packets"),
            spark_sum("byte_count").alias("total_bytes")
        )
        .orderBy(desc("flow_count"))
    )

    protocol_stats.show(truncate=False)

    # 3. Source IP traffic analysis
    print("\n3. SOURCE IP TRAFFIC ANALYSIS")

    source_stats = (
        df.groupBy("src_ip")
        .agg(
            count("*").alias("total_flows"),
            spark_sum("packet_count").alias("total_packets"),
            spark_sum("byte_count").alias("total_bytes"),
            avg("packet_count").alias("average_packets_per_flow")
        )
        .orderBy(desc("total_packets"))
    )

    source_stats.show(10, truncate=False)

    # 4. Top flow endpoint ports
    print("\n4. TOP FLOW ENDPOINT PORTS")

    port_stats = (
        df.groupBy("dst_port")
        .agg(
            count("*").alias("flow_count"),
            spark_sum("packet_count").alias("total_packets")
        )
        .orderBy(desc("flow_count"))
    )

    port_stats.show(15, truncate=False)
    # 5. Top 10 flows by packet count
    print("\n5. TOP 10 FLOWS BY PACKET COUNT")

    high_volume = (
        df.select(
            "src_ip", "dst_port", "protocol",
            "packet_count", "byte_count"
        )
        .orderBy(desc("packet_count"))
        .limit(10)
    )

    high_volume.show(10, truncate=False)
    # 6. Save Spark results without Hadoop CSV writers
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    save_spark_dataframe(
        protocol_stats,
        OUTPUT_DIR / "protocol_distribution.csv"
    )

    save_spark_dataframe(
        source_stats,
        OUTPUT_DIR / "source_ip_analysis.csv"
    )

    save_spark_dataframe(
        port_stats,
        OUTPUT_DIR / "port_analysis.csv"
    )

    save_spark_dataframe(
        high_volume,
        OUTPUT_DIR / "top_flows.csv"
    )

    print("\nSpark analysis results saved to:", OUTPUT_DIR)
    print("\nCYBERFLOW SPARK ANALYSIS COMPLETED SUCCESSFULLY")
    

finally:
    spark.stop()
