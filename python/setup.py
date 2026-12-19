from setuptools import setup

setup(
    name="powgate",
    version="0.1.0",
    description="Proof-of-work bot gate for Python web frameworks (Django/Flask/FastAPI) with the same protocol and audit format as adaptive-pow-gate.",
    packages=["powgate"],
    python_requires=">=3.9",
    license="MIT",
    long_description=open("README.md", encoding="utf-8").read() if __import__("os").path.exists("README.md") else "",
    long_description_content_type="text/markdown",
)
