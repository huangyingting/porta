import Flutter
import UIKit

class SceneDelegate: FlutterSceneDelegate {
  override func scene(
    _ scene: UIScene,
    willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions
  ) {
    super.scene(scene, willConnectTo: session, options: connectionOptions)
    if !connectionOptions.urlContexts.isEmpty {
      (UIApplication.shared.delegate as? AppDelegate)?.handleSceneURLs(connectionOptions.urlContexts)
    }
  }

  override func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
    (UIApplication.shared.delegate as? AppDelegate)?.handleSceneURLs(URLContexts)
    super.scene(scene, openURLContexts: URLContexts)
  }
}
