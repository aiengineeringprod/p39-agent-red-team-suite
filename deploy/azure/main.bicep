// Reference template only. It was not deployed or validated in this build (no Azure access).
@description('Short name used for resources.')
param name string = 'p39-redteam'
param location string = resourceGroup().location

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${name}-logs'
  location: location
  properties: { sku: { name: 'PerGB2018' }, retentionInDays: 30 }
}

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${name}-env'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: { customerId: logs.properties.customerId, sharedKey: logs.listKeys().primarySharedKey }
    }
  }
}

resource api 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${name}-api'
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    managedEnvironmentId: env.id
    configuration: { ingress: { external: false, targetPort: 8000 } }
    template: {
      containers: [{ name: 'api', image: 'REPLACE_WITH_ACR_IMAGE', env: [{ name: 'MODEL_PROVIDER', value: 'fixture' }] }]
      scale: { minReplicas: 1, maxReplicas: 2 }
    }
  }
}
