package org.jenkinsci.plugins.azurekeyvaultplugin;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.http.netty.NettyAsyncHttpClientBuilder;
import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.SecretClientBuilder;
import com.azure.security.keyvault.secrets.models.KeyVaultSecret;
import com.azure.security.keyvault.secrets.models.SecretProperties;
import com.cloudbees.hudson.plugins.folder.Folder;
import hudson.ExtensionList;
import hudson.model.FreeStyleProject;
import hudson.model.Item;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.KeyVaultCredentialsLoader;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.VaultCredential;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.jenkinsci.plugins.azurekeyvaultplugin.AzureCredentialsProviderTest.resolvedThroughCredentialsProvider;

@WithJenkins
class AzureCredentialsProviderLowkeyVaultTest {

    private static final int PORT = 8443;

    private static GenericContainer<?> lowkeyVault;
    private static SecretClient client;
    private static String vaultURL;

    private BiFunction<String, String, List<VaultCredential>> originalLoader;

    @BeforeAll
    static void startVault() throws Exception {
        Assumptions.assumeTrue(DockerClientFactory.instance().isDockerAvailable(), "Docker is not available");
        lowkeyVault = new GenericContainer<>(DockerImageName.parse("nagyesta/lowkey-vault:7.4.30"))
                // the default vault is registered for port 8443, relaxed ports let it answer on the mapped port
                .withEnv("LOWKEY_ARGS", "--LOWKEY_VAULT_RELAXED_PORTS=true")
                .withExposedPorts(PORT)
                .waitingFor(Wait.forHttps("/ping").allowInsecure().forPort(PORT));
        lowkeyVault.start();
        vaultURL = "https://" + lowkeyVault.getHost() + ":" + lowkeyVault.getMappedPort(PORT);

        SslContext trustAll = SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE).build();
        TokenCredential dummyToken = request -> Mono.just(new AccessToken("dummy", OffsetDateTime.now().plusHours(1)));
        client = new SecretClientBuilder()
                .vaultUrl(vaultURL)
                .credential(dummyToken)
                .httpClient(new NettyAsyncHttpClientBuilder(HttpClient.create().secure(ssl -> ssl.sslContext(trustAll))).build())
                // the emulator's auth challenge names a localhost resource, which is not a Key Vault domain
                .disableChallengeResourceVerification()
                .buildClient();

        setSecret("team-a", "team-a-value", Map.of("jenkins-folder", "team-a"));
        setSecret("multi", "multi-value", Map.of("jenkins-folder", "team-a/sub,team-b"));
        setSecret("shared-root", "root-value", Map.of("jenkinsID", "shared"));
        setSecret("shared-sub", "sub-value", Map.of("jenkinsID", "shared", "jenkins-folder", "team-a/sub"));
    }

    @AfterAll
    static void stopVault() {
        if (lowkeyVault != null) {
            lowkeyVault.stop();
        }
    }

    @BeforeEach
    void setUp() {
        originalLoader = AzureCredentialsProvider.vaultLoader;
        AzureCredentialsProvider.vaultLoader = (credentialID, keyVaultURL) -> KeyVaultCredentialsLoader.load(client, keyVaultURL);
    }

    @AfterEach
    void tearDown() {
        AzureCredentialsProvider.vaultLoader = originalLoader;
    }

    @Test
    void folderTagsFromTheVaultScopeTheCredentials(JenkinsRule j) throws Exception {
        AzureKeyVaultGlobalConfiguration global = AzureKeyVaultGlobalConfiguration.get();
        global.setCredentialID("azure-sp");
        global.setKeyVaultURL(vaultURL);
        ExtensionList.lookupSingleton(AzureCredentialsProvider.class).refreshCredentials();

        Folder teamA = j.jenkins.createProject(Folder.class, "team-a");
        Item inTeamA = teamA.createProject(FreeStyleProject.class, "job");
        Item inSub = teamA.createProject(Folder.class, "sub").createProject(FreeStyleProject.class, "job");
        Item inTeamB = j.jenkins.createProject(Folder.class, "team-b").createProject(FreeStyleProject.class, "job");

        assertThat(resolvedThroughCredentialsProvider(inSub, "team-a"), is("team-a-value"));
        assertThat(resolvedThroughCredentialsProvider(inTeamB, "team-a"), nullValue());

        assertThat(resolvedThroughCredentialsProvider(inTeamB, "multi"), is("multi-value"));
        assertThat(resolvedThroughCredentialsProvider(inTeamA, "multi"), nullValue());

        assertThat(resolvedThroughCredentialsProvider(inSub, "shared"), is("sub-value"));
        assertThat(resolvedThroughCredentialsProvider(inTeamA, "shared"), is("root-value"));
    }

    private static void setSecret(String name, String value, Map<String, String> tags) {
        client.setSecret(new KeyVaultSecret(name, value).setProperties(new SecretProperties().setTags(tags)));
    }
}
