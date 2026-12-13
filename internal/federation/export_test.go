package federation

// SetBaseURLs points the client at fakes of GitHub and Entra ID.
func (c *Client) SetBaseURLs(githubWeb, githubAPI, entra string) {
	c.githubWeb, c.githubAPI, c.entra = githubWeb, githubAPI, entra
}
