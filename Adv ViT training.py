import torch
import torch.nn as nn
import torchvision.transforms as transforms
import matplotlib.pyplot as plt
from torchvision.models import vit_b_16, ViT_B_16_Weights

# Load the pretrained ViT-B_16 model from torchvision
weights = ViT_B_16_Weights.DEFAULT
model = vit_b_16(weights=weights)
model.eval()

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
model = model.to(device)

# PGD attack function
def pgd_attack(model, images, labels, eps=0.1, alpha=0.01, iters=40):
    images = images.clone().detach().to(device)
    labels = labels.to(device)
    loss = nn.CrossEntropyLoss()
    ori_images = images.clone().detach()

    for i in range(iters):
        images.requires_grad = True
        outputs = model(images)
        model.zero_grad()
        cost = loss(outputs, labels)
        cost.backward()

        adv_images = images + alpha * images.grad.sign()
        eta = torch.clamp(adv_images - ori_images, min=-eps, max=eps)
        images = torch.clamp(ori_images + eta, min=0, max=1).detach()

    return images

# Dummy image (malware image) with shape (1, 3, 224, 224)
dummy_image = torch.rand((1, 3, 224, 224)).to(device)
dummy_label = torch.tensor([1]).to(device)  # Replace with real label

# Normalize image as per ViT expected input
transform_norm = weights.transforms()
image = transform_norm(dummy_image)

# PGD attack
adv_image = pgd_attack(model, image, dummy_label, eps=0.03, alpha=0.005, iters=10)

# Unnormalize for visualization (optional)
unnorm = transforms.Normalize(mean=[-1, -1, -1], std=[2, 2, 2])
original = unnorm(image.squeeze().cpu()).permute(1, 2, 0).detach().numpy()
adversarial = unnorm(adv_image.squeeze().cpu()).permute(1, 2, 0).detach().numpy()
perturb = (adversarial - original)

# Plot
plt.figure(figsize=(12, 4))

plt.subplot(1, 3, 1)
plt.imshow(original.clip(0, 1))
plt.title("Original")

plt.subplot(1, 3, 2)
plt.imshow(adversarial.clip(0, 1))
plt.title("Adversarial")

plt.subplot(1, 3, 3)
plt.imshow((perturb * 10).clip(0, 1))  # Scaled for visibility
plt.title("Perturbation")

plt.tight_layout()
plt.show()
