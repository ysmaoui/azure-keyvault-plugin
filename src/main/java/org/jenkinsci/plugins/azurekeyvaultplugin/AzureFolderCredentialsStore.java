package org.jenkinsci.plugins.azurekeyvaultplugin;

import hudson.model.Item;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.ReadOnlyAzureCredentialsStore;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * Lists the secrets of the global vault that are restricted to a folder, on that folder's credentials page.
 */
@Restricted(NoExternalUse.class)
public class AzureFolderCredentialsStore extends ReadOnlyAzureCredentialsStore {
    AzureFolderCredentialsStore(AzureCredentialsProvider provider, Item folder) {
        super(AzureCredentialsProvider.class, folder, () -> provider.getCredentialsTaggedFor(folder),
                "Azure Key Vault (global vault)");
    }
}
