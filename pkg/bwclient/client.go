package bwclient

import (
	"log"
	"strings"

	"github.com/go-resty/resty/v2"
)

type serverURLs struct {
	preLoginURL string
	identityURL string
	syncURL     string
}

type preLogin struct {
	Kdf           int `json:"Kdf"`
	KdfIterations int `json:"KdfIterations"`
}

type LoginInfo struct {
	Key          string `json:"Key"`
	PrivateKey   string `json:"PrivateKey"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
}

type Field struct {
	Name  string
	Type  int
	Value string
}

type Cipher struct {
	Edit       bool
	Favorite   bool
	Fields     []Field
	FolderID   string
	ID         string
	Name       string
	Notes      string
	Object     string
	SecureNote struct {
		Fields []Field
		Name   string
		Notes  string
		Type   int
	}
	Login struct {
		Fields   []Field
		Name     string
		Notes    string
		Username string
		Password string
		URI      string
	}
	Type         int
	ViewPassword bool
}

type Vault struct {
	Ciphers []Cipher
}

type Client struct {
	server   string
	login    LoginInfo
	Vault    Vault
	rawVault string
	key      []byte
	macKey   []byte
}

func getURLs(server string) serverURLs {
	if server != "" {
		baseURL := server
		if !strings.HasPrefix(baseURL, "http") {
			baseURL = "https://" + baseURL
		}
		if !strings.HasSuffix(baseURL, "/") {
			baseURL = baseURL + "/"
		}
		return serverURLs{
			baseURL + "api/accounts/prelogin",
			baseURL + "identity/connect/token",
			baseURL + "api/sync",
		}
	}

	log.Fatal("Fill in the URLS for official!")
	return serverURLs{
		"",
		"",
		"",
	}

}

func New(server string) Client {
	return Client{server: server}
}

// Login to the bitwarden server
func (bwclient *Client) Login(email string, password string) error {
	client := resty.New()
	urls := getURLs(bwclient.server)
	body := `{"email":"` + email + `"}`
	prelogin := preLogin{}
	var err error
	_, err = client.R().
		SetHeader("Content-Type", "application/json").
		SetBody(body).
		SetResult(&prelogin).
		Post(urls.preLoginURL)
	if err != nil {
		return err
	}
	masterPasswordHash := hashedPassword([]byte(password), []byte(strings.ToLower(email)), prelogin.KdfIterations)

	_, err = client.R().
		SetHeader("Content-Type", "application/x-www-form-urlencoded").
		SetFormData(map[string]string{
			"grant_type":       "password",
			"username":         email,
			"password":         masterPasswordHash,
			"scope":            "api offline_access",
			"client_id":        "browser",
			"deviceType":       "3",
			"deviceIdentifier": "aac2e34a-44db-42ab-a733-5322dd582c3d",
			"deviceName":       "firefox",
			"devicePushToken":  "",
		}).
		SetResult(&bwclient.login).
		Post(urls.identityURL)
	if err != nil {
		return err
	}
	masterKey := makeKey([]byte(password), []byte(email), prelogin.KdfIterations)
	key, macKey := StretchKey(masterKey)
	stretched, err := decrypt(bwclient.login.Key, key, macKey)
	if err != nil {
		return err
	}
	bwclient.key, bwclient.macKey = stretched[:32], stretched[32:64]

	return nil
}

func (bwclient *Client) Sync() error {
	client := resty.New()
	urls := getURLs(bwclient.server)
	var err error
	var resp *resty.Response
	resp, err = client.R().SetHeader("Authorization", "Bearer "+bwclient.login.AccessToken).
		SetResult(&bwclient.Vault).
		Get(urls.syncURL)
	bwclient.rawVault = resp.String()
	return err
}

func (bwclient *Client) Decrypt(value string) ([]byte, error) {
	return decrypt(value, bwclient.key, bwclient.macKey)
}
