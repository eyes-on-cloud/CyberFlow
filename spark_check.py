
import os
import sys

# Force Spark workers to use this project's Python interpreter
python_executable = sys.executable

os.environ["PYSPARK_PYTHON"] = python_executable
os.environ["PYSPARK_DRIVER_PYTHON"] = python_executable

from pyspark.sql import SparkSession

spark = (
    SparkSession.builder
    .appName("CyberFlow-Spark-Check")
    .master("local[*]")
    .config("spark.pyspark.python", python_executable)
    .config("spark.pyspark.driver.python", python_executable)
    .config("spark.sql.shuffle.partitions", "2")
    .getOrCreate()
)

spark.sparkContext.setLogLevel("ERROR")

data = [
    (1, "TCP", 1200),
    (2, "UDP", 800),
    (3, "TCP", 1500),
    (4, "ICMP", 400),
]

columns = ["flow_id", "protocol", "packet_count"]

df = spark.createDataFrame(data, columns)

print("\nCYBERFLOW PYSPARK TEST")
print("----------------------")

print("Python:", python_executable)
print("Spark version:", spark.version)

print("\nFlow data:")
df.show()

print("\nProtocol distribution:")
df.groupBy("protocol").count().show()

print("\nTotal flows:", df.count())

spark.stop()

print("SPARK TEST SUCCESSFUL")
