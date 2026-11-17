# One-off data loader for AWS: the same Synthea bundles as local, baked into an image.
# Built from the repository root by manage.py:
#   docker build -f deploy/aws/loader.Dockerfile .
# Using the local files (not running Synthea in the cloud) means the cloud has
# exactly the same members as your laptop, only with different HAPI ids.
FROM python:3.12-slim
WORKDIR /srv
COPY gateway/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY gateway/load_synthea.py gateway/create_attribution_group.py ./
COPY data/output/fhir /data/output/fhir
CMD ["sh", "-c", "python load_synthea.py /data/output/fhir --wait --skip-if-loaded && python create_attribution_group.py"]
