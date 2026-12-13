import os
from setuptools import setup, find_packages

version = os.getenv("PACKAGE_VERSION", "0.0.0")

setup(
    name="pybose",
    version=version,
    description="An unofficial Python API for controlling Bose soundbars and speakers.",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="cavefire",
    author_email="timo@cavefire.net",
    url="https://github.com/cavefire/pybose",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "PyJWT>=2.8.0",
        "requests>=2.31.0",
        "websockets>=13.0",
        "zeroconf>=0.132.0",
    ],
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3 :: Only",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.10",
)