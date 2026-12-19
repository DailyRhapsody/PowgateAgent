from setuptools import setup

setup(
    name="powgate",
    version="2.1.0",
    description="Proof-of-work bot gate for Python web frameworks (Django/Flask/FastAPI) with auditable middleware and control-plane policy agent.",
    packages=["powgate"],
    package_data={"powgate": ["solver.js"]},
    include_package_data=True,
    python_requires=">=3.9",
    license="MIT",
    long_description=open("README.md", encoding="utf-8").read() if __import__("os").path.exists("README.md") else "",
    long_description_content_type="text/markdown",
    entry_points={"console_scripts": ["powgate=powgate.cli:main"]},
)
