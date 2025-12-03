#!/usr/bin/env bash
set -e
set -o pipefail

# Script Name : generate_splunk_certs.sh
# Description : Standardized, secure generation of Splunk self-signed certificates with SAN support.

#######################################
# Configuration
#######################################

# Default Output Directory
CERT_BASE_DIR=${1:-"/opt/splunk/etc/auth/certs"}
mkdir -p "$CERT_BASE_DIR"
chmod 700 "$CERT_BASE_DIR"

echo "Certificates will be stored in: $CERT_BASE_DIR"

# Defaults
DEFAULT_COUNTRY="SE"
DEFAULT_STATE="Vasterbotten"
DEFAULT_LOCALITY="Umea"
DEFAULT_ORG="itops"
DEFAULT_OU="soc"
DEFAULT_EMAIL="soc@acme.com"

# cleanup temporary config files on exit
cleanup() {
    rm -f openssl_temp.cnf
}
trap cleanup EXIT

get_input() {
    local prompt="$1"
    local default="$2"
    local var_name="$3"
    read -p "$prompt [$default]: " input
    eval $var_name="\${input:-$default}"
}

# Function to generate a specific certificate type
generate_leaf_cert() {
    local cert_name="$1"
    local common_name="$2"
    local password="$3"
    local filename="Splunk${cert_name}"

    echo
    echo "----------------------------------------"
    echo "Processing: $cert_name Certificate"
    echo "----------------------------------------"

    # Create OpenSSL Config for SANs
    cat > openssl_temp.cnf <<EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = $COUNTRY
ST = $STATE
L = $LOCALITY
O = $ORGANIZATION
OU = $ORGANIZATIONALUNIT
CN = $common_name
emailAddress = $EMAIL

[v3_req]
keyUsage = keyEncipherment, dataEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = $common_name
DNS.2 = localhost
IP.1 = 127.0.0.1
EOF
    
    # Generating key (Permissions 600 set implicitly by umask or explicit chmod later)
    openssl genrsa -aes256 -passout pass:"$password" -out "${CERT_BASE_DIR}/${filename}Private.key" 2048
    chmod 600 "${CERT_BASE_DIR}/${filename}Private.key"

    # For Web Certs, no pass due to usability
    if [[ "$cert_name" == "Web" ]]; then
        echo "Removing password from Web Private Key..."
        mv "${CERT_BASE_DIR}/${filename}Private.key" "${CERT_BASE_DIR}/${filename}Private.key.enc"
        openssl rsa -in "${CERT_BASE_DIR}/${filename}Private.key.enc" -passin pass:"$password" -out "${CERT_BASE_DIR}/${filename}Private.key"
        chmod 600 "${CERT_BASE_DIR}/${filename}Private.key"
        rm "${CERT_BASE_DIR}/${filename}Private.key.enc"
    fi

    # Create CSR using the config file
    openssl req -new -key "${CERT_BASE_DIR}/${filename}Private.key" \
        -passin pass:"$password" \
        -out "${CERT_BASE_DIR}/${filename}Certificate.csr" \
        -config openssl_temp.cnf

    # Sign the CSR with the CA
    openssl x509 -req -in "${CERT_BASE_DIR}/${filename}Certificate.csr" -sha256 \
        -CA "${CERT_BASE_DIR}/SplunkCACertificate.pem" \
        -CAkey "${CERT_BASE_DIR}/SplunkCAPrivate.key" \
        -passin pass:"$CA_PASSWORD" \
        -CAcreateserial \
        -out "${CERT_BASE_DIR}/${filename}Certificate.pem" \
        -days 1095 \
        -extensions v3_req -extfile openssl_temp.cnf

    # Create Combined PEM (Cert + Key)
    # If key is encrypted, Splunk might prompt for pass on startup unless configured in inputs.conf
    cat "${CERT_BASE_DIR}/${filename}Certificate.pem" "${CERT_BASE_DIR}/${filename}Private.key" > "${CERT_BASE_DIR}/${filename}Certificate_Combined.pem"
    chmod 600 "${CERT_BASE_DIR}/${filename}Certificate_Combined.pem"
}

echo "=== Certificate Subject Details ==="
get_input "Enter Country" "$DEFAULT_COUNTRY" COUNTRY
get_input "Enter State" "$DEFAULT_STATE" STATE
get_input "Enter Locality" "$DEFAULT_LOCALITY" LOCALITY
get_input "Enter Organization" "$DEFAULT_ORG" ORGANIZATION
get_input "Enter Org Unit" "$DEFAULT_OU" ORGANIZATIONALUNIT
get_input "Enter Email" "$DEFAULT_EMAIL" EMAIL

echo -e "\n=== Common Names ==="

HOSTNAME=$(hostname)
get_input "Enter CA Common Name" "SplunkCA" CA_CN
get_input "Enter Server Common Name" "$HOSTNAME" SERVER_CN
get_input "Enter Web Common Name" "$HOSTNAME" WEB_CN
get_input "Enter Inputs Common Name" "$HOSTNAME" INPUT_CN
get_input "Enter Outputs Common Name" "$HOSTNAME" OUTPUT_CN
FORWARDER_CN="forwarder"

echo -e "\n=== Passwords ==="
echo "Note: Input is hidden."
read -s -p "Enter CA Password: " CA_PASSWORD
echo
read -s -p "Enter Generic Component Password (Server/Inputs/Outputs): " COMPONENT_PASSWORD
echo

# Forwarder password, usually distributed in many places
FORWARDER_PASSWORD="forwarderPassword"

echo -e "\n=== Generating Root CA ==="
# Generate CA Key
openssl genrsa -aes256 -passout pass:"$CA_PASSWORD" -out "${CERT_BASE_DIR}/SplunkCAPrivate.key" 2048
chmod 600 "${CERT_BASE_DIR}/SplunkCAPrivate.key"

# Generate CA Cert
openssl req -new -x509 -days 3650 -key "${CERT_BASE_DIR}/SplunkCAPrivate.key" \
    -passin pass:"$CA_PASSWORD" \
    -out "${CERT_BASE_DIR}/SplunkCACertificate.pem" \
    -subj "/C=$COUNTRY/ST=$STATE/L=$LOCALITY/O=$ORGANIZATION/OU=$ORGANIZATIONALUNIT/CN=$CA_CN/emailAddress=$EMAIL"

# Generate leaf cert
generate_leaf_cert "Server"    "$SERVER_CN"    "$COMPONENT_PASSWORD"
generate_leaf_cert "Web"       "$WEB_CN"       "$COMPONENT_PASSWORD"
generate_leaf_cert "Inputs"    "$INPUT_CN"     "$COMPONENT_PASSWORD"
generate_leaf_cert "Outputs"   "$OUTPUT_CN"    "$COMPONENT_PASSWORD"
generate_leaf_cert "Forwarder" "$FORWARDER_CN" "$FORWARDER_PASSWORD"

echo
echo "======================================"
echo "       Generation Complete"
echo "======================================"

cat <<EOF

# Ansible / Automation Variables:
cca_splunk_extension_cert_rootca: 'SplunkCACertificate.pem'
cca_splunk_extension_server_cert: 'SplunkServerCertificate.pem'
cca_splunk_extension_server_key: 'SplunkServerPrivate.key'
cca_splunk_extension_inputs_cert: 'SplunkInputsCertificate.pem'
cca_splunk_extension_inputs_key: 'SplunkInputsPrivate.key'
cca_splunk_extension_outputs_cert: 'SplunkOutputsCertificate.pem'
cca_splunk_extension_outputs_key: 'SplunkOutputsPrivate.key'
cca_splunk_extension_web_cert: 'SplunkWebCertificate.pem'
cca_splunk_extension_web_key: 'SplunkWebPrivate.key'

EOF
