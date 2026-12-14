package infisical

import (
	"encoding/base64"

	sdk "github.com/infisical/go-sdk"
)

// GetSecret reads secretName at secretPath ("/" for the root).
func (c *Client) GetSecret(secretName, secretPath string) (string, error) {
	secret, err := c.sdk.Secrets().Retrieve(sdk.RetrieveSecretOptions{
		SecretKey:   secretName,
		ProjectID:   c.secProject,
		Environment: c.environment,
		SecretPath:  secretPath,
	})
	if err != nil {
		return "", err
	}
	return secret.SecretValue, nil
}

// KMSGetKey returns the ID of the KMS key called keyName.
func (c *Client) KMSGetKey(keyName string) (string, error) {
	key, err := c.sdk.Kms().Keys().GetByName(sdk.KmsGetKeyByNameOptions{
		ProjectId: c.kmsProject,
		KeyName:   keyName,
	})
	if err != nil {
		return "", err
	}
	return key.KeyId, nil
}

// KMSEncrypt encrypts data, which must be base64, and returns the ciphertext.
func (c *Client) KMSEncrypt(keyID, data string) (string, error) {
	return c.sdk.Kms().EncryptData(sdk.KmsEncryptDataOptions{
		KeyId:     keyID,
		Plaintext: data,
	})
}

// KMSDecrypt returns the plaintext of ciphertext, as base64.
func (c *Client) KMSDecrypt(keyID, ciphertext string) (string, error) {
	return c.sdk.Kms().DecryptData(sdk.KmsDecryptDataOptions{
		KeyId:      keyID,
		Ciphertext: ciphertext,
	})
}

// KMSSign signs data with RSASSA-PSS SHA-256.
func (c *Client) KMSSign(keyID, data string) (string, error) {
	signature, err := c.sdk.Kms().Signing().SignData(sdk.KmsSignDataOptions{
		KeyId:            keyID,
		Data:             base64.StdEncoding.EncodeToString([]byte(data)),
		SigningAlgorithm: "RSASSA_PSS_SHA_256",
	})
	if err != nil {
		return "", err
	}
	return string(signature), nil
}

// KMSVerify checks a signature made by KMSSign.
func (c *Client) KMSVerify(keyID, data, signature string) (bool, error) {
	result, err := c.sdk.Kms().Signing().VerifyData(sdk.KmsVerifyDataOptions{
		KeyId:            keyID,
		Data:             base64.StdEncoding.EncodeToString([]byte(data)),
		Signature:        base64.StdEncoding.EncodeToString([]byte(signature)),
		SigningAlgorithm: "RSASSA_PSS_SHA_256",
	})
	if err != nil {
		return false, err
	}
	return result.SignatureValid, nil
}

// KMSPublicKey returns a sign-verify key's public key as Infisical gives it.
func (c *Client) KMSPublicKey(keyID string) (string, error) {
	return c.sdk.Kms().Signing().GetPublicKey(sdk.KmsGetPublicKeyOptions{KeyId: keyID})
}

// KMSCreateKey makes an AES-256-GCM encrypt-decrypt key called name (lowercase
// letters, digits and hyphens) and returns its ID.
func (c *Client) KMSCreateKey(name, description string) (string, error) {
	res, err := c.sdk.Kms().Keys().Create(sdk.KmsCreateKeyOptions{
		KeyUsage:            "encrypt-decrypt",
		Description:         description,
		Name:                name,
		EncryptionAlgorithm: "aes-256-gcm",
		ProjectId:           c.kmsProject,
	})
	if err != nil {
		return "", err
	}
	return res.KeyId, nil
}

// KMSDeleteKey deletes a key for good. Everything encrypted with it becomes
// unreadable.
func (c *Client) KMSDeleteKey(keyID string) error {
	_, err := c.sdk.Kms().Keys().Delete(sdk.KmsDeleteKeyOptions{KeyId: keyID})
	return err
}
