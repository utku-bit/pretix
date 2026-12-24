from setuptools import find_packages, setup


setup(
    name="pretix-anonymous-feedback",
    version="1.0.0",
    packages=find_packages(),
    package_data={"pretix_anonymous_feedback": ["templates/pretixplugins/anonymousfeedback/*.html"]},
    entry_points={"pretix.plugin": ["pretix_anonymous_feedback = pretix_anonymous_feedback"]},
)
