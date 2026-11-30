# Settings shared by the lab scripts. Every value can be overridden from the
# environment, so you never need to edit this file:
#   export PROJECT=my-project-id     # your own Google Cloud project
#   PROJECT=my-project-id ./free-vm.sh tcp1
# Unset, it is the project gcloud uses now (gcloud config get-value project).
PROJECT=${PROJECT:-$(gcloud config get-value project 2>/dev/null)}
# The always-free e2-micro only exists in us-central1, us-east1 and us-west1.
ZONE=${ZONE:-us-central1-a}
IMAGE_FAMILY=${IMAGE_FAMILY:-ubuntu-2404-lts-amd64}
IMAGE_PROJECT=${IMAGE_PROJECT:-ubuntu-os-cloud}
