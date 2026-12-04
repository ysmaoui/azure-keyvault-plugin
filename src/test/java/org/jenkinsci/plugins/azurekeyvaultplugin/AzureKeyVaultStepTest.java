package org.jenkinsci.plugins.azurekeyvaultplugin;

import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.models.KeyVaultSecret;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.microsoft.azure.util.AzureImdsCredentials;
import hudson.model.ItemGroup;
import hudson.model.Result;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.FolderScope;
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition;
import org.jenkinsci.plugins.workflow.cps.SnippetizerTester;
import org.jenkinsci.plugins.workflow.job.WorkflowJob;
import org.jenkinsci.plugins.workflow.job.WorkflowRun;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockFolder;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class AzureKeyVaultStepTest {

    private static final String VAULT = "https://step.vault.azure.net/";
    private static final String AZURE_CREDENTIAL_ID = "azure-msi";

    private final Map<String, KeyVaultSecret> vault = new HashMap<>();
    private BiFunction<SecretClient, AzureKeyVaultSecret, KeyVaultSecret> originalFetcher;

    @BeforeEach
    void setUp() {
        originalFetcher = AzureKeyVaultStep.ExecutionImpl.secretFetcher;
        AzureKeyVaultStep.ExecutionImpl.secretFetcher = (client, secret) -> vault.get(secret.getName());
        secret("untagged", "untagged-value", Map.of());
        secret("team-a-secret", "team-a-value", Map.of(FolderScope.TAG, "team-a"));
        secret("empty-tag", "empty-tag-value", Map.of(FolderScope.TAG, " , "));
    }

    @AfterEach
    void tearDown() {
        AzureKeyVaultStep.ExecutionImpl.secretFetcher = originalFetcher;
    }

    @Test
    void configRoundTrip(JenkinsRule j) throws Exception {
        SnippetizerTester st = new SnippetizerTester(j);
        List<AzureKeyVaultSecret> secrets = Collections.singletonList(new AzureKeyVaultSecret("Secret", "hi", "HI"));
        AzureKeyVaultStep step = new AzureKeyVaultStep(secrets);
        st.assertRoundTrip(step, """
                azureKeyVault([[envVariable: 'HI', name: 'hi', secretType: 'Secret']]) {
                    // some block
                }""");
        step.setCredentialID("credId");
        st.assertRoundTrip(step, """
                azureKeyVault(credentialID: 'credId', secrets: [[envVariable: 'HI', name: 'hi', secretType: 'Secret']]) {
                    // some block
                }""");
        step.setKeyVaultURL("https://mine.vault.azure.net");
        st.assertRoundTrip(step, """
                azureKeyVault(credentialID: 'credId', keyVaultURL: 'https://mine.vault.azure.net', secrets: [[envVariable: 'HI', name: 'hi', secretType: 'Secret']]) {
                    // some block
                }""");
    }

    @Test
    void stepReadsFolderScopedSecretInsideItsFolder(JenkinsRule j) throws Exception {
        MockFolder sub = j.createFolder("team-a").createProject(MockFolder.class, "sub");
        j.assertLogContains("length=12", j.buildAndAssertSuccess(pipeline(j, sub, "azureKeyVault", "team-a-secret")));
    }

    @Test
    void stepRefusesFolderScopedSecretOutsideItsFolder(JenkinsRule j) throws Exception {
        WorkflowJob job = pipeline(j, j.createFolder("team-ab"), "azureKeyVault", "team-a-secret");
        WorkflowRun run = j.buildAndAssertStatus(Result.FAILURE, job);
        j.assertLogContains("Secret team-a-secret is not available to team-ab/job", run);
        j.assertLogNotContains("team-a-value", run);
    }

    @Test
    void stepRefusesFolderScopedSecretAtRoot(JenkinsRule j) throws Exception {
        WorkflowJob job = pipeline(j, j.jenkins, "azureKeyVault", "team-a-secret");
        j.assertLogContains("Secret team-a-secret is not available to job", j.buildAndAssertStatus(Result.FAILURE, job));
    }

    @Test
    void stepRefusesSecretWithEmptyFolderTag(JenkinsRule j) throws Exception {
        WorkflowJob job = pipeline(j, j.createFolder("team-a"), "azureKeyVault", "empty-tag");
        j.assertLogContains("Secret empty-tag is not available to team-a/job", j.buildAndAssertStatus(Result.FAILURE, job));
    }

    @Test
    void stepReadsUntaggedSecretAnywhere(JenkinsRule j) throws Exception {
        j.assertLogContains("length=14", j.buildAndAssertSuccess(pipeline(j, j.jenkins, "azureKeyVault", "untagged")));
        j.assertLogContains("length=14", j.buildAndAssertSuccess(
                pipeline(j, j.createFolder("team-b"), "azureKeyVault", "untagged")));
    }

    @Test
    void buildWrapperChecksFolderScope(JenkinsRule j) throws Exception {
        WorkflowRun run = j.buildAndAssertStatus(Result.FAILURE,
                pipeline(j, j.createFolder("team-b"), "withAzureKeyvault", "team-a-secret"));
        j.assertLogContains("Secret team-a-secret is not available to team-b/job", run);
        j.assertLogNotContains("team-a-value", run);

        j.assertLogContains("length=12", j.buildAndAssertSuccess(
                pipeline(j, j.createFolder("team-a"), "withAzureKeyvault", "team-a-secret")));
    }

    private void secret(String name, String value, Map<String, String> tags) {
        KeyVaultSecret secret = new KeyVaultSecret(name, value);
        secret.getProperties().setTags(tags);
        vault.put(name, secret);
    }

    private static WorkflowJob pipeline(JenkinsRule j, ItemGroup<?> parent, String step, String secretName) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new AzureImdsCredentials(CredentialsScope.GLOBAL, AZURE_CREDENTIAL_ID, "msi"));
        String options = step.equals("azureKeyVault")
                ? "credentialID: '%s', keyVaultURL: '%s', secrets: [[envVariable: 'S', name: '%s', secretType: 'Secret']]"
                : "credentialIDOverride: '%s', keyVaultURLOverride: '%s', azureKeyVaultSecrets: [[envVariable: 'S', name: '%s', secretType: 'Secret']]";
        WorkflowJob job = parent instanceof MockFolder folder
                ? folder.createProject(WorkflowJob.class, "job")
                : j.createProject(WorkflowJob.class, "job");
        job.setDefinition(new CpsFlowDefinition(
                step + "(" + String.format(options, AZURE_CREDENTIAL_ID, VAULT, secretName) + ") { echo \"length=${env.S.length()}\" }",
                true));
        return job;
    }
}
